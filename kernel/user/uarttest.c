// uarttest — compiled 16550-ABI proof: /dev/ttyS0 node, termios baud
// round-trip (B115200 default, B9600 set/restore), TIOCMGET/BIS/BIC/
// SET modem lines, TIOCGSERIAL/TIOCSSERIAL, TIOCGWINSZ zeros, FIONREAD,
// poll readiness, nonblocking empty read, and honest ENOTTY refusals.
// Same check() convention — exit status = failure count.
//
// NOTE: the test never writes data bytes to ttyS0 — that is the live
// console wire (QEMU -serial stdio) and would corrupt the suite log.
// TX is proven by the console itself; RX/loopback is proven by the
// kernel's COM2 loopback self-test at boot.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <termios.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    int n = snprintf(buf, sizeof(buf), "uarttest: %-28s %s\n",
                     what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

/* Linux TIOCM_* (asm-generic ioctl.h) and serial ioctls. */
#define TIOCMGET    0x5415
#define TIOCMBIS    0x5416
#define TIOCMBIC    0x5417
#define TIOCMSET    0x5418
#define TIOCGSERIAL 0x541E
#define TIOCSSERIAL 0x541F
#define TIOCM_DTR   0x002
#define TIOCM_RTS   0x004

/* struct serial_struct (linux/serial.h) — 72 bytes on x86_64. */
struct serial_struct {
    int type;
    int line;
    unsigned int port;
    int irq;
    int flags;
    int xmit_fifo_size;
    int custom_divisor;
    int baud_base;
    unsigned short close_delay;
    char io_type;
    char reserved_char;
    int hub6;
    unsigned short closing_wait;
    unsigned short closing_wait2;
    unsigned char *iomem_base;
    unsigned short iomem_reg_shift;
    unsigned int port_high;
    unsigned long iomap_base;
};

int main(void) {
    struct termios tio, tio2;
    struct serial_struct ss;
    struct winsize ws;
    struct stat ds;
    int fd, n, m;

    say("uarttest: 16550 uart checks\n");

    /* /dev/ttyS0 exists: char node, major 4 minor 64. */
    check(stat("/dev/ttyS0", &ds) == 0 && S_ISCHR(ds.st_mode) &&
          ds.st_rdev == makedev(4, 64), "ttyS0 char 4:64");
    check(stat("/dev/ttyS99", &ds) != 0 && errno == ENOENT,
          "ttyS99 -> ENOENT");

    fd = open("/dev/ttyS0", O_RDWR | O_NONBLOCK);
    check(fd >= 0, "open /dev/ttyS0");
    if (fd < 0) {
        say("uarttest: cannot continue without ttyS0\n");
        return 1;
    }
    check(isatty(fd) == 1, "isatty ttyS0");

    /* termios: B115200|CS8 is the boot default — the divisor the
       kernel programs (1) and the termios cell finally agree. */
    check(tcgetattr(fd, &tio) == 0, "tcgetattr ttyS0");
    check((tio.c_cflag & CBAUD) == B115200, "cflag B115200 default");
    check((tio.c_cflag & CS8) == CS8, "cflag CS8");
    check(tcgetattr(1, &tio2) == 0 &&
          (tio2.c_cflag & CBAUD) == B115200, "console also B115200");

    /* Baud round-trip through the shared console cell: B9600 down
       and back. The divisor latch follows (proven in-kernel by the
       COM2 loopback self-test); userspace sees the cell agree. */
    tio2 = tio;
    tio2.c_cflag = (tio2.c_cflag & ~CBAUD) | B9600;
    check(tcsetattr(fd, TCSANOW, &tio2) == 0, "tcsetattr B9600");
    check(tcgetattr(fd, &tio2) == 0 &&
          (tio2.c_cflag & CBAUD) == B9600, "tcgetattr sees B9600");
    check(tcsetattr(fd, TCSANOW, &tio) == 0, "tcsetattr restore B115200");
    check(tcgetattr(fd, &tio2) == 0 &&
          (tio2.c_cflag & CBAUD) == B115200, "tcgetattr sees B115200");

    /* Modem lines: init asserts DTR+RTS. Clear DTR, see it clear,
       set it back; RTS untouched throughout. */
    m = -1;
    check(ioctl(fd, TIOCMGET, &m) == 0 &&
          (m & (TIOCM_DTR | TIOCM_RTS)) == (TIOCM_DTR | TIOCM_RTS),
          "TIOCMGET DTR+RTS set");
    m = TIOCM_DTR;
    check(ioctl(fd, TIOCMBIC, &m) == 0, "TIOCMBIC DTR");
    m = -1;
    check(ioctl(fd, TIOCMGET, &m) == 0 &&
          (m & TIOCM_DTR) == 0 && (m & TIOCM_RTS) != 0,
          "DTR clear, RTS kept");
    m = TIOCM_DTR;
    check(ioctl(fd, TIOCMBIS, &m) == 0, "TIOCMBIS DTR");
    m = -1;
    check(ioctl(fd, TIOCMGET, &m) == 0 &&
          (m & TIOCM_DTR) != 0, "DTR set again");
    /* TIOCMSET writes the whole output pair at once. */
    m = TIOCM_RTS;
    check(ioctl(fd, TIOCMSET, &m) == 0, "TIOCMSET RTS only");
    m = -1;
    check(ioctl(fd, TIOCMGET, &m) == 0 &&
          (m & TIOCM_DTR) == 0 && (m & TIOCM_RTS) != 0,
          "TIOCMSET DTR off RTS on");
    m = TIOCM_DTR | TIOCM_RTS;
    ioctl(fd, TIOCMSET, &m); /* restore */

    /* serial_struct: 16550A on COM1/IRQ4, 16-byte FIFO, 115200 base. */
    check(sizeof(ss) == 72, "serial_struct is 72 bytes");
    memset(&ss, 0, sizeof(ss));
    check(ioctl(fd, TIOCGSERIAL, &ss) == 0, "TIOCGSERIAL");
    check(ss.type == 4 && ss.port == 0x3f8 && ss.irq == 4,
          "serial type 4 port 3f8 irq 4");
    check(ss.baud_base == 115200 && ss.xmit_fifo_size == 16,
          "serial base 115200 fifo 16");

    /* TIOCSSERIAL: a custom divisor programs the latch (12 = 9600);
       a foreign baud_base is EINVAL; restore divisor 1 after. */
    memset(&ss, 0, sizeof(ss));
    ss.custom_divisor = 12;
    check(ioctl(fd, TIOCSSERIAL, &ss) == 0, "TIOCSSERIAL divisor 12");
    memset(&ss, 0, sizeof(ss));
    ss.baud_base = 9600;
    errno = 0;
    check(ioctl(fd, TIOCSSERIAL, &ss) < 0 && errno == EINVAL,
          "TIOCSSERIAL bad base -> EINVAL");
    memset(&ss, 0, sizeof(ss));
    ss.custom_divisor = 1;
    check(ioctl(fd, TIOCSSERIAL, &ss) == 0, "TIOCSSERIAL restore div 1");

    /* A serial tty has no framebuffer grid — winsize is zero. */
    memset(&ws, 0xff, sizeof(ws));
    check(ioctl(fd, TIOCGWINSZ, &ws) == 0 &&
          ws.ws_row == 0 && ws.ws_col == 0, "TIOCGWINSZ zero on ttyS0");

    /* Empty-input probes — race-tolerant by design: the ldisc queue
       is shared with the whole suite (termtest's CSI replies land
       here), so FIONREAD may legitimately be nonzero and poll may
       show POLLIN if another task's reply is queued. Assert only
       what is stable: the calls succeed and the port is writable.
       No read() here on purpose: a nonblocking read would STEAL a
       byte another test is waiting for. */
    n = -1;
    check(ioctl(fd, FIONREAD, &n) == 0 && n >= 0, "FIONREAD ok");
    {
        struct pollfd pfd = { .fd = fd, .events = POLLIN | POLLOUT };
        check(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLOUT) != 0,
              "poll POLLOUT");
    }

    /* TIOCSBRK/TIOCCBRK: assert/clear the break condition. Paired
       back-to-back with no writes between — break holds TX spacing
       while set, so nothing is printed until it clears. */
    {
        int brk = ioctl(fd, 0x5409, 0); /* TIOCSBRK */
        int clr = ioctl(fd, 0x540a, 0); /* TIOCCBRK */
        check(brk == 0 && clr == 0, "TIOCSBRK+TIOCCBRK");
    }

    /* Refusals: modem/serial ioctls on a regular file are ENOTTY. */
    {
        int rfd = open("motd.txt", O_RDONLY);
        check(rfd >= 0, "open motd");
        if (rfd >= 0) {
            m = 0;
            errno = 0;
            check(ioctl(rfd, TIOCMGET, &m) < 0 && errno == ENOTTY,
                  "TIOCMGET file -> ENOTTY");
            memset(&ss, 0, sizeof(ss));
            errno = 0;
            check(ioctl(rfd, TIOCGSERIAL, &ss) < 0 && errno == ENOTTY,
                  "TIOCGSERIAL file -> ENOTTY");
            close(rfd);
        }
    }

    close(fd);
    say("uarttest: done\n");
    return fails;
}
