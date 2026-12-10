/* uart16550.c — C reference for the pure 16550 computations ported by
 * this rung, written from the PC16550D datasheet tables (the record
 * for this rung: ~/linux-ref does not exist on this machine, and the
 * task forbids cloning Linux without the coordinator).
 *
 * Covered here: baud divisor, termios CBAUD -> baud, IIR interrupt
 * decode, LCR construction, TIOCM bits from MCR/MSR. The register
 * I/O, FIFOs and IRQ plumbing live in kernel/src/uart.rs and are
 * verified by the COM2 loopback self-test + uarttest under QEMU.
 */
#include <stdint.h>

#define UART_CLK 1843200u

/* Divisor for a baud rate, rounded to nearest: divisor =
 * 1843200 / (baud * 16). 0 when the rate is 0 or unachievable
 * (divisor would exceed 0xffff — below ~2 baud); rates above the
 * 115200 maximum clamp to divisor 1, the closest the 1.8432 MHz
 * clock can do, like Linux's 8250 clamp. u64 math keeps the
 * computation total: no wrap, no division by zero, for any u32. */
uint32_t uart_divisor(uint32_t baud) {
    if (baud == 0)
        return 0;
    uint64_t d = (1843200ull + 8ull * baud) / (16ull * baud);
    if (d == 0)
        return 1;
    if (d > 0xffffu)
        return 0;
    return (uint32_t)d;
}

/* Baud rate for a termios c_cflag CBAUD code (asm-generic termbits.h:
 * low nibble B0..B38400, 0x1001..0x100f B57600..B4000000).
 * 0 = B0 hangup; -1 = unmapped code. */
int32_t uart_baud_from_cflag(uint32_t cflag) {
    switch (cflag & 0x100fu) {
    case 0:
        return 0;
    case 1:
        return 50;
    case 2:
        return 75;
    case 3:
        return 110;
    case 4:
        return 134;
    case 5:
        return 150;
    case 6:
        return 200;
    case 7:
        return 300;
    case 8:
        return 600;
    case 9:
        return 1200;
    case 10:
        return 1800;
    case 11:
        return 2400;
    case 12:
        return 4800;
    case 13:
        return 9600;
    case 14:
        return 19200;
    case 15:
        return 38400;
    case 0x1001:
        return 57600;
    case 0x1002:
        return 115200;
    case 0x1003:
        return 230400;
    case 0x1004:
        return 460800;
    case 0x1005:
        return 500000;
    case 0x1006:
        return 576000;
    case 0x1007:
        return 921600;
    case 0x1008:
        return 1000000;
    case 0x1009:
        return 1152000;
    case 0x100a:
        return 1500000;
    case 0x100b:
        return 2000000;
    case 0x100c:
        return 2500000;
    case 0x100d:
        return 3000000;
    case 0x100e:
        return 3500000;
    case 0x100f:
        return 4000000;
    default:
        return -1;
    }
}

/* IIR interrupt decode: 0 = no interrupt pending (bit 0 set),
 * 1 = modem status, 2 = THRE empty, 3 = received data available,
 * 4 = receiver line status, 5 = RX timeout (RDA + bit 3). */
uint32_t uart_iir_decode(uint8_t iir) {
    if (iir & 0x01)
        return 0;
    switch ((iir >> 1) & 0x03) {
    case 0:
        return 1;
    case 1:
        return 2;
    case 2:
        return (iir & 0x08) ? 5 : 3;
    default:
        return 4;
    }
}

/* LCR byte for word length 5..8, parity 0 none / 1 odd / 2 even /
 * 3 mark / 4 space, stop bits 1 or 2. Out-of-range inputs clamp to
 * the nearest legal setting, like the kernel driver's set_line. */
uint8_t uart_lcr_build(uint32_t data_bits, uint32_t parity, uint32_t stop_bits) {
    uint8_t lcr = 0;
    if (data_bits < 5)
        data_bits = 5;
    if (data_bits > 8)
        data_bits = 8;
    lcr |= (uint8_t)(data_bits - 5) & 0x03;
    switch (parity) {
    case 1:
        lcr |= 0x08;
        break;
    case 2:
        lcr |= 0x18;
        break;
    case 3:
        lcr |= 0x28;
        break;
    case 4:
        lcr |= 0x38;
        break;
    default:
        break;
    }
    if (stop_bits >= 2)
        lcr |= 0x04;
    return lcr;
}

/* Linux TIOCM_* modem bits from the MCR (DTR/RTS outputs) and MSR
 * (CTS/DCD/RI/DSR inputs). */
uint32_t uart_tiocm_from_regs(uint8_t mcr, uint8_t msr) {
    uint32_t b = 0;
    if (mcr & 0x01)
        b |= 0x002; /* TIOCM_DTR */
    if (mcr & 0x02)
        b |= 0x004; /* TIOCM_RTS */
    if (msr & 0x10)
        b |= 0x020; /* TIOCM_CTS */
    if (msr & 0x80)
        b |= 0x040; /* TIOCM_CAR (DCD) */
    if (msr & 0x40)
        b |= 0x080; /* TIOCM_RNG (RI) */
    if (msr & 0x20)
        b |= 0x100; /* TIOCM_DSR */
    return b;
}
