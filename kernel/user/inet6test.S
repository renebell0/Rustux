# inet6test.S - AF_INET6 socket checks: socket/bind/listen/accept/
# connect/send/recv + getsockopt(IPV6_V6ONLY), poll, FIONREAD.
# Loopback-only by design (no IPv6 wire routing yet): every peer
# is ::1 or ::, so the test runs entirely inside the kernel's
# loopback pair. Exit code = failing check number (0 = pass).
#
# Recorded host-Linux values live in docs/af-inet6/cases.jsonl.
# Two documented divergences are asserted as-implemented:
#  - sendto() with an explicit address on a connect()ed UDP socket
#    answers EISCONN (-106), matching this tree's UDPv4 arm.
#  - accept4() with SOCK_NONBLOCK answers EINVAL (-22), not
#    Linux's EAGAIN (-11) on an empty backlog: this tree has no
#    nonblocking sockets — fd_accept refuses the flag honestly
#    (host recording accept_empty_nonblock got -11).
# The host recorder's UDP sendto EPERM was a sandbox artifact, not
# a Linux semantic: the real-Linux value 5/3 is asserted here.
#
# socket=41 connect=42 accept4=288 sendto=44 recvfrom=45
# shutdown=48 bind=49 listen=50 getsockname=51 getpeername=52
# setsockopt=54 getsockopt=55 ioctl=16 poll=7 write=1 exit=60.
    .global _start
    .text
_start:
    # --- 1: socket(AF_INET6=10, SOCK_DGRAM=2, 0) -> fd ---
    mov $41, %eax
    mov $10, %edi
    mov $2, %esi
    xor %edx, %edx
    syscall
    test %rax, %rax
    js e1
    mov %rax, %r12              # r12 = udp A
    # --- 2: socket(AF_INET6, SOCK_STREAM=1, 0) -> fd ---
    mov $41, %eax
    mov $10, %edi
    mov $1, %esi
    xor %edx, %edx
    syscall
    test %rax, %rax
    js e2
    mov %rax, %r13              # r13 = tcp listener
    # --- 3: socket(AF_INET6, SOCK_SEQPACKET=5, 0) -> -94 ---
    mov $41, %eax
    mov $10, %edi
    mov $5, %esi
    xor %edx, %edx
    syscall
    cmp $-94, %rax
    jne e3
    # --- 4: socket(AF_INET6, DGRAM, IPPROTO_TCP=6) -> -93 ---
    mov $41, %eax
    mov $10, %edi
    mov $2, %esi
    mov $6, %edx
    syscall
    cmp $-93, %rax
    jne e4
    # --- 5: socket(AF_INET6, STREAM, IPPROTO_UDP=17) -> -93 ---
    mov $41, %eax
    mov $10, %edi
    mov $1, %esi
    mov $17, %edx
    syscall
    cmp $-93, %rax
    jne e5
    # --- 6: socket(AF_INET6, SOCK_RAW=3, 0) -> -93 ---
    mov $41, %eax
    mov $10, %edi
    mov $3, %esi
    xor %edx, %edx
    syscall
    cmp $-93, %rax
    jne e6
    # --- 7: socket(AF_INET6, SOCK_RAW, 58) -> -94 ---
    mov $41, %eax
    mov $10, %edi
    mov $3, %esi
    mov $58, %edx
    syscall
    cmp $-94, %rax
    jne e7
    # --- 8: bind(A, {::}:40001, 28) -> 0 ---
    mov %r12d, %edi
    lea sa_any40001(%rip), %rsi
    mov $28, %edx
    mov $49, %eax
    syscall
    test %rax, %rax
    jnz e8
    # --- 9: getsockname(A) -> fam 10, port 40001, addr ::, len 28 ---
    mov %r12d, %edi
    lea sa_out(%rip), %rsi
    lea alen(%rip), %rdx
    movl $28, alen(%rip)
    mov $51, %eax
    syscall
    test %rax, %rax
    jnz e9
    cmpl $28, alen(%rip)
    jne e9
    cmpw $10, sa_out(%rip)
    jne e9
    cmpw $0x419c, sa_out+2(%rip)  # htons(40001)
    jne e9
    cmpq $0, sa_out+8(%rip)
    jne e9
    cmpq $0, sa_out+16(%rip)
    jne e9
    # --- 10: socket dgram -> B; bind B same port -> -98 ---
    mov $41, %eax
    mov $10, %edi
    mov $2, %esi
    xor %edx, %edx
    syscall
    test %rax, %rax
    js e10
    mov %rax, %r14              # r14 = udp B
    mov %eax, %edi
    lea sa_any40001(%rip), %rsi
    mov $28, %edx
    mov $49, %eax
    syscall
    cmp $-98, %rax
    jne e10
    # --- 11: bind(B, {::1}:40002, 28) -> 0 ---
    mov %r14d, %edi
    lea sa_loop40002(%rip), %rsi
    mov $28, %edx
    mov $49, %eax
    syscall
    test %rax, %rax
    jnz e11
    # --- 12: socket dgram -> C; bind C foreign 2001:db8::1 -> -99 ---
    mov $41, %eax
    mov $10, %edi
    mov $2, %esi
    xor %edx, %edx
    syscall
    test %rax, %rax
    js e12
    mov %rax, %r15              # r15 = udp C
    mov %eax, %edi
    lea sa_foreign(%rip), %rsi
    mov $28, %edx
    mov $49, %eax
    syscall
    cmp $-99, %rax
    jne e12
    # --- 13: bind(C, {::}:40004, len 16) -> -22 ---
    mov %r15d, %edi
    lea sa_any40004(%rip), %rsi
    mov $16, %edx
    mov $49, %eax
    syscall
    cmp $-22, %rax
    jne e13
    # --- 14: bind(C, wrong family AF_INET, len 28) -> -97 ---
    mov %r15d, %edi
    lea sa_wrongfam(%rip), %rsi
    mov $28, %edx
    mov $49, %eax
    syscall
    cmp $-97, %rax
    jne e14
    # --- 15: getsockopt(A, IPPROTO_IPV6=41, V6ONLY=26) -> 0 ---
    # V6ONLY defaults to 0 like Linux since run-641 dual-stack
    # (the run-639/640 divergence of default 1 is removed).
    mov %r12d, %edi
    mov $41, %esi
    mov $26, %edx
    lea optval(%rip), %r10
    lea optlen(%rip), %r8
    movl $4, optlen(%rip)
    mov $55, %eax
    syscall
    test %rax, %rax
    jnz e15
    cmpl $0, optval(%rip)
    jne e15
    # --- 16: setsockopt(A, 41, 26, 1) -> 0; get -> 1 ---
    mov %r12d, %edi
    mov $41, %esi
    mov $26, %edx
    lea one(%rip), %r10
    mov $4, %r8
    mov $54, %eax
    syscall
    test %rax, %rax
    jnz e16
    mov %r12d, %edi
    mov $41, %esi
    mov $26, %edx
    lea optval(%rip), %r10
    lea optlen(%rip), %r8
    movl $4, optlen(%rip)
    mov $55, %eax
    syscall
    test %rax, %rax
    jnz e16
    cmpl $1, optval(%rip)
    jne e16
    # --- 17: setsockopt(A, 41, 26, 0) -> 0; get -> 0; restore 1 ---
    mov %r12d, %edi
    mov $41, %esi
    mov $26, %edx
    lea zero(%rip), %r10
    mov $4, %r8
    mov $54, %eax
    syscall
    test %rax, %rax
    jnz e17
    mov %r12d, %edi
    mov $41, %esi
    mov $26, %edx
    lea optval(%rip), %r10
    lea optlen(%rip), %r8
    movl $4, optlen(%rip)
    mov $55, %eax
    syscall
    test %rax, %rax
    jnz e17
    cmpl $0, optval(%rip)
    jne e17
    mov %r12d, %edi
    mov $41, %esi
    mov $26, %edx
    lea one(%rip), %r10
    mov $4, %r8
    mov $54, %eax
    syscall
    test %rax, %rax
    jnz e17
    # --- 18: socket dgram -> D; getsockname -> port 0, addr :: ---
    mov $41, %eax
    mov $10, %edi
    mov $2, %esi
    xor %edx, %edx
    syscall
    test %rax, %rax
    js e18
    mov %rax, %rbx              # rbx = udp D
    mov %eax, %edi
    lea sa_out(%rip), %rsi
    lea alen(%rip), %rdx
    movl $28, alen(%rip)
    mov $51, %eax
    syscall
    test %rax, %rax
    jnz e18
    cmpw $10, sa_out(%rip)
    jne e18
    cmpw $0, sa_out+2(%rip)
    jne e18
    cmpq $0, sa_out+8(%rip)
    jne e18
    cmpq $0, sa_out+16(%rip)
    jne e18
    # --- 19: getpeername(D, unconnected) -> -107 ---
    mov %ebx, %edi
    lea sa_out(%rip), %rsi
    lea alen(%rip), %rdx
    movl $28, alen(%rip)
    mov $52, %eax
    syscall
    cmp $-107, %rax
    jne e19
    # --- 20: bind(listener, {::}:0) -> 0; listen(4) -> 0 ---
    mov %r13d, %edi
    lea sa_any0(%rip), %rsi
    mov $28, %edx
    mov $49, %eax
    syscall
    test %rax, %rax
    jnz e20
    mov %r13d, %edi
    mov $4, %esi
    mov $50, %eax
    syscall
    test %rax, %rax
    jnz e20
    # --- 21: getsockname(listener) -> fam 10, addr ::, port != 0 ---
    mov %r13d, %edi
    lea sa_out(%rip), %rsi
    lea alen(%rip), %rdx
    movl $28, alen(%rip)
    mov $51, %eax
    syscall
    test %rax, %rax
    jnz e21
    cmpw $10, sa_out(%rip)
    jne e21
    cmpw $0, sa_out+2(%rip)
    je e21
    cmpq $0, sa_out+8(%rip)
    jne e21
    cmpq $0, sa_out+16(%rip)
    jne e21
    movw sa_out+2(%rip), %ax
    movw %ax, lport(%rip)       # save listener port (BE bytes)
    # --- 22: accept4(listener, NULL, NULL, SOCK_NONBLOCK) -> -22 ---
    # (tree divergence, see header: no nonblocking sockets, the
    # flag itself is refused with EINVAL; Linux answers -11 here)
    mov %r13d, %edi
    xor %esi, %esi
    xor %edx, %edx
    mov $0x800, %r10d           # SOCK_NONBLOCK
    mov $288, %eax
    syscall
    cmp $-22, %rax
    jne e22
    # --- 23: socket stream -> client; connect(::1:lport) -> 0 ---
    mov $41, %eax
    mov $10, %edi
    mov $1, %esi
    xor %edx, %edx
    syscall
    test %rax, %rax
    js e23
    mov %rax, %rbp              # rbp = tcp client
    movw lport(%rip), %ax
    movw %ax, sa_conn+2(%rip)
    mov %ebp, %edi
    lea sa_conn(%rip), %rsi
    mov $28, %edx
    mov $42, %eax
    syscall
    test %rax, %rax
    jnz e23
    # --- 24: accept4(listener, sa_peer, &alen, 0) -> fd ---
    mov %r13d, %edi
    lea sa_peer(%rip), %rsi
    lea alen(%rip), %rdx
    movl $28, alen(%rip)
    xor %r10d, %r10d
    mov $288, %eax
    syscall
    test %rax, %rax
    js e24
    mov %rax, fd_acc(%rip)
    # --- 25: getpeername(acc) -> ::1, port != 0; getsockname -> lport, ::1 ---
    mov fd_acc(%rip), %edi
    lea sa_out(%rip), %rsi
    lea alen(%rip), %rdx
    movl $28, alen(%rip)
    mov $52, %eax
    syscall
    test %rax, %rax
    jnz e25
    cmpw $10, sa_out(%rip)
    jne e25
    cmpw $0, sa_out+2(%rip)
    je e25
    cmpq $0, sa_out+8(%rip)
    jne e25
    movabs $0x0100000000000000, %rax
    cmpq %rax, sa_out+16(%rip)  # ::1 tail
    jne e25
    mov fd_acc(%rip), %edi
    lea sa_out(%rip), %rsi
    lea alen(%rip), %rdx
    movl $28, alen(%rip)
    mov $51, %eax
    syscall
    test %rax, %rax
    jnz e25
    movw lport(%rip), %ax
    cmpw %ax, sa_out+2(%rip)
    jne e25
    cmpq $0, sa_out+8(%rip)
    jne e25
    movabs $0x0100000000000000, %rax
    cmpq %rax, sa_out+16(%rip)
    jne e25
    # --- 26: send(client, "ping6", 5) -> 5 ---
    mov %ebp, %edi
    lea s_ping(%rip), %rsi
    mov $5, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $44, %eax
    syscall
    cmp $5, %rax
    jne e26
    # --- 27: recv(acc, buf, 16) -> 5, "ping6" ---
    mov fd_acc(%rip), %edi
    lea rbuf(%rip), %rsi
    mov $16, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $45, %eax
    syscall
    cmp $5, %rax
    jne e27
    movl rbuf(%rip), %eax
    cmpl $0x676e6970, %eax      # "ping"
    jne e27
    cmpb $0x36, rbuf+4(%rip)    # "6"
    jne e27
    # --- 28: send(acc, "pong6", 5) -> 5; recv(client) -> 5, "pong6" ---
    mov fd_acc(%rip), %edi
    lea s_pong(%rip), %rsi
    mov $5, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $44, %eax
    syscall
    cmp $5, %rax
    jne e28
    mov %ebp, %edi
    lea rbuf(%rip), %rsi
    mov $16, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $45, %eax
    syscall
    cmp $5, %rax
    jne e28
    movl rbuf(%rip), %eax
    cmpl $0x676e6f70, %eax      # "pong"
    jne e28
    cmpb $0x36, rbuf+4(%rip)
    jne e28
    # --- 29: connect(A, ::1:40002) -> 0 ---
    mov %r12d, %edi
    lea sa_loop40002(%rip), %rsi
    mov $28, %edx
    mov $42, %eax
    syscall
    test %rax, %rax
    jnz e29
    # --- 30: send(A, "world", 5) -> 5 ---
    mov %r12d, %edi
    lea s_world(%rip), %rsi
    mov $5, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $44, %eax
    syscall
    cmp $5, %rax
    jne e30
    # --- 31: recvfrom(B) -> 5, "world", src ::1:40001 ---
    mov %r14d, %edi
    lea rbuf(%rip), %rsi
    mov $16, %edx
    xor %r10d, %r10d
    lea sa_out(%rip), %r8
    lea alen(%rip), %r9
    movl $28, alen(%rip)
    mov $45, %eax
    syscall
    cmp $5, %rax
    jne e31
    movl rbuf(%rip), %eax
    cmpl $0x6c726f77, %eax      # "worl"
    jne e31
    cmpb $0x64, rbuf+4(%rip)    # "d"
    jne e31
    cmpw $10, sa_out(%rip)
    jne e31
    cmpw $0x419c, sa_out+2(%rip)  # htons(40001)
    jne e31
    cmpq $0, sa_out+8(%rip)
    jne e31
    movabs $0x0100000000000000, %rax
    cmpq %rax, sa_out+16(%rip)
    jne e31
    # --- 32: getpeername(A) -> ::1:40002, len 28 ---
    mov %r12d, %edi
    lea sa_out(%rip), %rsi
    lea alen(%rip), %rdx
    movl $28, alen(%rip)
    mov $52, %eax
    syscall
    test %rax, %rax
    jnz e32
    cmpl $28, alen(%rip)
    jne e32
    cmpw $10, sa_out(%rip)
    jne e32
    cmpw $0x429c, sa_out+2(%rip)  # htons(40002)
    jne e32
    cmpq $0, sa_out+8(%rip)
    jne e32
    movabs $0x0100000000000000, %rax
    cmpq %rax, sa_out+16(%rip)
    jne e32
    # --- 33: sendto(D, "hi6", 3, ::1:40002) -> 3 (unconnected) ---
    mov %ebx, %edi
    lea s_hi(%rip), %rsi
    mov $3, %edx
    xor %r10d, %r10d
    lea sa_loop40002(%rip), %r8
    mov $28, %r9d
    mov $44, %eax
    syscall
    cmp $3, %rax
    jne e33
    # --- 34: poll(B, POLLIN, 0) -> 1 with POLLIN ---
    mov %r14d, pf(%rip)
    movw $1, pf+4(%rip)
    movw $0, pf+6(%rip)
    lea pf(%rip), %rdi
    mov $1, %esi
    xor %edx, %edx
    mov $7, %eax
    syscall
    cmp $1, %rax
    jne e34
    testw $1, pf+6(%rip)
    jz e34
    # --- 35: ioctl(B, FIONREAD=0x541B) -> 0, val 3 ---
    mov %r14d, %edi
    mov $0x541b, %esi
    lea fion(%rip), %rdx
    mov $16, %eax
    syscall
    test %rax, %rax
    jnz e35
    cmpl $3, fion(%rip)
    jne e35
    # --- 36: recvfrom(B) -> 3, "hi6", src ::1, port != 0 ---
    # rbuf must be cleared first: the 3-byte read leaves rbuf[3]
    # untouched, and it still holds 'l' from check 31's "world"
    # (run-640: the old "(rbuf zeroed)" comment was wrong — the
    # buffer is .zero 64 in BSS, zeroed once at load, never again).
    movl $0, rbuf(%rip)
    mov %r14d, %edi
    lea rbuf(%rip), %rsi
    mov $16, %edx
    xor %r10d, %r10d
    lea sa_out(%rip), %r8
    lea alen(%rip), %r9
    movl $28, alen(%rip)
    mov $45, %eax
    syscall
    cmp $3, %rax
    jne e36
    movl rbuf(%rip), %eax
    cmpl $0x00366968, %eax      # "hi6\0" (rbuf cleared above)
    jne e36
    cmpw $10, sa_out(%rip)
    jne e36
    cmpw $0, sa_out+2(%rip)
    je e36
    cmpq $0, sa_out+8(%rip)
    jne e36
    movabs $0x0100000000000000, %rax
    cmpq %rax, sa_out+16(%rip)
    jne e36
    # --- 37: connect(D, 2001:db8::1:40009) -> 0 (pins, no route check) ---
    mov %ebx, %edi
    lea sa_foreign9(%rip), %rsi
    mov $28, %edx
    mov $42, %eax
    syscall
    test %rax, %rax
    jnz e37
    # --- 38: sendto(A connected, explicit addr) -> -106 EISCONN ---
    mov %r12d, %edi
    lea s_hi(%rip), %rsi
    mov $1, %edx
    xor %r10d, %r10d
    lea sa_loop40002(%rip), %r8
    mov $28, %r9d
    mov $44, %eax
    syscall
    cmp $-106, %rax
    jne e38
    # --- 39: shutdown(A, SHUT_WR=1) -> 0; send(A) -> -32 EPIPE ---
    mov %r12d, %edi
    mov $1, %esi
    mov $48, %eax
    syscall
    test %rax, %rax
    jnz e39
    mov %r12d, %edi
    lea s_hi(%rip), %rsi
    mov $1, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $44, %eax
    syscall
    cmp $-32, %rax
    jne e39
    # --- 40: bind(C, {::}:0) -> 0; getsockname -> port != 0 ---
    mov %r15d, %edi
    lea sa_any0(%rip), %rsi
    mov $28, %edx
    mov $49, %eax
    syscall
    test %rax, %rax
    jnz e40
    mov %r15d, %edi
    lea sa_out(%rip), %rsi
    lea alen(%rip), %rdx
    movl $28, alen(%rip)
    mov $51, %eax
    syscall
    test %rax, %rax
    jnz e40
    cmpw $10, sa_out(%rip)
    jne e40
    cmpw $0, sa_out+2(%rip)
    je e40
    jmp report
e1:  mov $60, %eax
    mov $1, %edi
    syscall
    ud2
e2:  mov $60, %eax
    mov $2, %edi
    syscall
    ud2
e3:  mov $60, %eax
    mov $3, %edi
    syscall
    ud2
e4:  mov $60, %eax
    mov $4, %edi
    syscall
    ud2
e5:  mov $60, %eax
    mov $5, %edi
    syscall
    ud2
e6:  mov $60, %eax
    mov $6, %edi
    syscall
    ud2
e7:  mov $60, %eax
    mov $7, %edi
    syscall
    ud2
e8:  mov $60, %eax
    mov $8, %edi
    syscall
    ud2
e9:  mov $60, %eax
    mov $9, %edi
    syscall
    ud2
e10: mov $60, %eax
    mov $10, %edi
    syscall
    ud2
e11: mov $60, %eax
    mov $11, %edi
    syscall
    ud2
e12: mov $60, %eax
    mov $12, %edi
    syscall
    ud2
e13: mov $60, %eax
    mov $13, %edi
    syscall
    ud2
e14: mov $60, %eax
    mov $14, %edi
    syscall
    ud2
e15: mov $60, %eax
    mov $15, %edi
    syscall
    ud2
e16: mov $60, %eax
    mov $16, %edi
    syscall
    ud2
e17: mov $60, %eax
    mov $17, %edi
    syscall
    ud2
e18: mov $60, %eax
    mov $18, %edi
    syscall
    ud2
e19: mov $60, %eax
    mov $19, %edi
    syscall
    ud2
e20: mov $60, %eax
    mov $20, %edi
    syscall
    ud2
e21: mov $60, %eax
    mov $21, %edi
    syscall
    ud2
e22: mov $60, %eax
    mov $22, %edi
    syscall
    ud2
e23: mov $60, %eax
    mov $23, %edi
    syscall
    ud2
e24: mov $60, %eax
    mov $24, %edi
    syscall
    ud2
e25: mov $60, %eax
    mov $25, %edi
    syscall
    ud2
e26: mov $60, %eax
    mov $26, %edi
    syscall
    ud2
e27: mov $60, %eax
    mov $27, %edi
    syscall
    ud2
e28: mov $60, %eax
    mov $28, %edi
    syscall
    ud2
e29: mov $60, %eax
    mov $29, %edi
    syscall
    ud2
e30: mov $60, %eax
    mov $30, %edi
    syscall
    ud2
e31: mov $60, %eax
    mov $31, %edi
    syscall
    ud2
e32: mov $60, %eax
    mov $32, %edi
    syscall
    ud2
e33: mov $60, %eax
    mov $33, %edi
    syscall
    ud2
e34: mov $60, %eax
    mov $34, %edi
    syscall
    ud2
e35: mov $60, %eax
    mov $35, %edi
    syscall
    ud2
e36: mov $60, %eax
    mov $36, %edi
    syscall
    ud2
e37: mov $60, %eax
    mov $37, %edi
    syscall
    ud2
e38: mov $60, %eax
    mov $38, %edi
    syscall
    ud2
e39: mov $60, %eax
    mov $39, %edi
    syscall
    ud2
e40: mov $60, %eax
    mov $40, %edi
    syscall
    ud2

report:
    mov $1, %eax
    mov $1, %edi
    lea msg(%rip), %rsi
    mov $(msg_end - msg), %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall

    .data
msg:    .ascii "inet6test: af_inet6 socket checks done\n"
msg_end:
s_ping: .ascii "ping6"
s_pong: .ascii "pong6"
s_world: .ascii "world"
s_hi:   .ascii "hi6"
# sockaddr_in6 {family=10, port BE, flowinfo 0, addr, scope 0}
sa_any40001: .word 10
        .byte 0x9c,0x41
        .long 0
        .zero 16
        .long 0
sa_any40004: .word 10
        .byte 0x9c,0x44
        .long 0
        .zero 16
        .long 0
sa_any0: .word 10
        .byte 0,0
        .long 0
        .zero 16
        .long 0
sa_loop40002: .word 10
        .byte 0x9c,0x42
        .long 0
        .zero 15
        .byte 1
        .long 0
sa_foreign: .word 10
        .byte 0x9c,0x43
        .long 0
        .byte 0x20,0x01,0x0d,0xb8
        .zero 12
        .long 0
sa_foreign9: .word 10
        .byte 0x9c,0x49
        .long 0
        .byte 0x20,0x01,0x0d,0xb8
        .zero 12
        .long 0
sa_wrongfam: .word 2
        .byte 0x9c,0x44
        .long 0
        .zero 16
        .long 0
sa_conn: .word 10
        .word 0
        .long 0
        .zero 15
        .byte 1
        .long 0
fd_acc: .quad 0
lport:  .word 0
alen:   .long 28
optval: .long 0
optlen: .long 4
one:    .long 1
zero:   .long 0
fion:   .long 0
pf:     .long 0
        .word 0
        .word 0
sa_out: .zero 28
sa_peer: .zero 28
rbuf:   .zero 64
