/* Invariant selftest — independent of digest parity */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "wrappers.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

static int act_log[32][3]; static int act_n; static unsigned char act_val[32][64]; static int act_vlen[32];
static int rec(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen){
    (void)ctx; act_log[act_n][1]=(int)hdrlen; act_log[act_n][2]=tag;
    act_vlen[act_n]=(int)vlen; memcpy(act_val[act_n], value, vlen < 64 ? vlen : 64); act_n++;
    return 0;
}
static int rec0(void *c, size_t h, unsigned char t, const void *v, size_t l){ act_log[act_n][0]=0; return rec(c,h,t,v,l); }
static int rec1(void *c, size_t h, unsigned char t, const void *v, size_t l){ act_log[act_n][0]=1; return rec(c,h,t,v,l); }
static int rec2(void *c, size_t h, unsigned char t, const void *v, size_t l){ act_log[act_n][0]=2; return rec(c,h,t,v,l); }
static int rec3(void *c, size_t h, unsigned char t, const void *v, size_t l){ act_log[act_n][0]=3; return rec(c,h,t,v,l); }
static const asn1_action_t log_actions[4] = { rec0, rec1, rec2, rec3 };
static const struct asn1_decoder d_seq_log = { m_seq, sizeof(m_seq), log_actions };
static const struct asn1_decoder d_act_log = { m_act, sizeof(m_act), log_actions };

int main(void){
    unsigned char blob[64]; int o=0;
    blob[o++]=0x30; blob[o++]=6; blob[o++]=0x02; blob[o++]=1; blob[o++]=5; blob[o++]=0x02; blob[o++]=1; blob[o++]=9;
    /* 1. valid SEQ decode, no actions */
    CHK(asn1_ber_decoder(&d_seq, 0, blob, o) == 0);
    /* 2. actions fire in machine order with correct slices */
    act_n = 0;
    CHK(asn1_ber_decoder(&d_seq_log, 0, blob, o) == 0);
    CHK(act_n == 0);  /* m_seq has no ACT ops */
    unsigned char ab[16]; int ao=0;
    ab[ao++]=0x02; ab[ao++]=2; ab[ao++]=0x01; ab[ao++]=0x02;   /* INT len2 {1,2} */
    act_n = 0;
    CHK(asn1_ber_decoder(&d_act_log, 0, ab, ao) == 0);
    CHK(act_n == 2);  /* MATCH_ACT(0) fires; MAYBE_ACT skips (LAST_MATCHED unset); ACT(2) fires */
    CHK(act_log[0][0] == 0 && act_log[1][0] == 2);
    CHK(act_vlen[0] == 2 && act_val[0][0] == 1 && act_val[0][1] == 2);
    CHK(act_log[0][1] == 2);  /* hdrlen */
    CHK(act_log[0][2] == 0x02);  /* tag */
    /* 3. indefinite length */
    unsigned char indef[16]; int io=0;
    indef[io++]=0x30; indef[io++]=0x80; indef[io++]=0x02; indef[io++]=1; indef[io++]=5; indef[io++]=0; indef[io++]=0;
    CHK(asn1_ber_decoder(&d_indef, 0, indef, io) == 0);
    /* 4. error classes */
    CHK(asn1_ber_decoder(&d_seq, 0, blob, o - 1) == -EBADMSG);   /* truncation */
    unsigned char badtag[8] = {0x31, 4, 0x02, 1, 5, 0x02, 1, 9}; /* SET not SEQ */
    CHK(asn1_ber_decoder(&d_seq, 0, badtag, 8) == -EBADMSG);     /* tag mismatch */
    unsigned char longtag[5] = {0x1f, 0x81, 0x02, 0x01, 5};
    CHK(asn1_ber_decoder(&d_seq, 0, longtag, 5) == -EBADMSG);    /* long tag */
    unsigned char biglen[8] = {0x30, 0x83, 0x00, 0x00, 0x01, 0x02, 1, 5};
    CHK(asn1_ber_decoder(&d_seq, 0, biglen, 8) == -EBADMSG);     /* length too long (n=3 > 2) */
    CHK(asn1_ber_decoder(&d_overrun, 0, blob, o) == -EBADMSG);   /* machine overrun */
    CHK(asn1_ber_decoder(&d_consunder, 0, blob, o) == -EBADMSG); /* cons stack underflow */
    CHK(asn1_ber_decoder(&d_jumpunder, 0, blob, o) == -EBADMSG); /* jump stack underflow */
    CHK(asn1_ber_decoder(&d_reserved, 0, blob, o) == -EBADMSG);  /* reserved opcode */
    unsigned char big[65540]; memset(big, 0, sizeof(big));
    CHK(asn1_ber_decoder(&d_seq, 0, big, 65536) == -EMSGSIZE);   /* datalen cap */
    CHK(asn1_ber_decoder(&d_seq, 0, big, 65535) == -EBADMSG);    /* within cap: decode error not EMSGSIZE */
    /* 5. jump/return round trip: SEQ { [0] CONS { INT } } */
    unsigned char jb[16]; int jo=0;
    jb[jo++]=0x30; jb[jo++]=5; jb[jo++]=0xA0; jb[jo++]=3;
    jb[jo++]=0x02; jb[jo++]=1; jb[jo++]=5;
    CHK(asn1_ber_decoder(&d_jump, 0, jb, jo) == 0);
    /* 6. SET OF repetition */
    unsigned char sob[32]; int so=0;
    sob[so++]=0x30; sob[so++]=6;
    sob[so++]=0x02; sob[so++]=1; sob[so++]=1;
    sob[so++]=0x02; sob[so++]=1; sob[so++]=2;
    CHK(asn1_ber_decoder(&d_setof, 0, sob, so) == 0);
    /* 7. real certificate decodes under the real x509 machine */
    FILE *f = fopen("/tmp/testcert.der", "rb");
    if (f) {
        static unsigned char cert[65536];
        size_t n = fread(cert, 1, sizeof(cert), f);
        fclose(f);
        CHK(asn1_ber_decoder(&x509_decoder, 0, cert, n) == 0);
        CHK(asn1_ber_decoder(&pkcs7_decoder, 0, cert, n) == -EBADMSG);
    } else {
        printf("SKIP: no /tmp/testcert.der\n");
    }
    /* 8. every truncation of a valid blob is 0 or -EBADMSG, never a crash */
    for (int cut = 0; cut <= o; cut++) {
        int r = asn1_ber_decoder(&d_seq, 0, blob, cut);
        CHK(r == 0 || r == -EBADMSG);
    }
    printf(fails ? "SELFTEST FAIL (%d)\n" : "SELFTEST PASS\n", fails);
    return fails != 0;
}
