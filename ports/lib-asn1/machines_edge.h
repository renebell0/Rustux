/* hand-crafted edge machines (shared by wrappers.c and tests) */
/* ---- hand-crafted edge machines ---- */
#define T_UNIV_CONS_SEQ   _tag(UNIV, CONS, SEQ)
#define T_UNIV_PRIM_INT   _tag(UNIV, PRIM, INT)
#define T_UNIV_PRIM_OID   _tag(UNIV, PRIM, OID)
#define T_CONT_CONS_0     _tagn(CONT, CONS, 0)

/* SEQ { INT, INT } */
static const unsigned char m_seq[] = {
	ASN1_OP_MATCH, T_UNIV_CONS_SEQ,
	ASN1_OP_MATCH, T_UNIV_PRIM_INT,
	ASN1_OP_MATCH, T_UNIV_PRIM_INT,
	ASN1_OP_END_SEQ,
	ASN1_OP_COMPLETE,
};
/* SEQ OF ANY (repetition via END_SEQ_OF jump-back) */
static const unsigned char m_seqof[] = {
	ASN1_OP_MATCH, T_UNIV_CONS_SEQ,
	ASN1_OP_MATCH_ANY_OR_SKIP,		/* [2] loop head */
	ASN1_OP_END_SEQ_OF, 2,			/* jump target */
	ASN1_OP_COMPLETE,
};
/* SEQ { [0] CONS { INT } } via MATCH_JUMP + RETURN */
static const unsigned char m_jump[] = {
	ASN1_OP_MATCH, T_UNIV_CONS_SEQ,		/* 0 outer SEQ */
	ASN1_OP_MATCH_JUMP, T_CONT_CONS_0, 7,	/* 2 jump to 7 */
	ASN1_OP_END_SEQ,			/* 5 outer */
	ASN1_OP_COMPLETE,			/* 6 */
	ASN1_OP_MATCH, T_UNIV_PRIM_INT,		/* 7 sub: inner INT */
	ASN1_OP_END_SEQ,			/* 9 ends the [0] cons */
	ASN1_OP_RETURN,				/* 10 */
};
/* MATCH_ACT + MAYBE_ACT */
static const unsigned char m_act[] = {
	ASN1_OP_MATCH_ACT, T_UNIV_PRIM_INT, 0,
	ASN1_OP_MAYBE_ACT, 1,
	ASN1_OP_ACT, 2,
	ASN1_OP_COMPLETE,
};
/* COND_MATCH_OR_SKIP + COND_FAIL */
static const unsigned char m_cond[] = {
	ASN1_OP_COND_MATCH_OR_SKIP, T_UNIV_PRIM_OID,
	ASN1_OP_COND_MATCH_OR_SKIP, T_UNIV_PRIM_INT,
	ASN1_OP_COND_FAIL,
	ASN1_OP_COMPLETE,
};
/* indefinite-length SEQ */
static const unsigned char m_indef[] = {
	ASN1_OP_MATCH, T_UNIV_CONS_SEQ,
	ASN1_OP_MATCH_ANY,
	ASN1_OP_END_SEQ,
	ASN1_OP_COMPLETE,
};
/* SET OF (END_SET_OF repetition) */
static const unsigned char m_setof[] = {
	ASN1_OP_MATCH, T_UNIV_CONS_SEQ,
	ASN1_OP_MATCH_ANY_OR_SKIP,		/* [2] */
	ASN1_OP_END_SET_OF, 2,
	ASN1_OP_COMPLETE,
};
/* machine overrun: COMPLETE missing (machlen small) */
static const unsigned char m_overrun[] = {
	ASN1_OP_MATCH, T_UNIV_CONS_SEQ,
};
/* jump stack overflow: JUMP to itself */
static const unsigned char m_jumpover[] = {
	ASN1_OP_MATCH_JUMP, T_UNIV_PRIM_INT, 0,	/* jump to 0 */
};
/* cons stack underflow: END_SEQ without MATCH cons */
static const unsigned char m_consunder[] = {
	ASN1_OP_END_SEQ,
	ASN1_OP_COMPLETE,
};
/* jump stack underflow: RETURN without JUMP */
static const unsigned char m_jumpunder[] = {
	ASN1_OP_RETURN,
};
/* reserved opcode 0x29 */
static const unsigned char m_reserved[] = {
	0x29,
};

static const struct asn1_decoder d_seq = { m_seq, sizeof(m_seq), (const asn1_action_t *)0 };
static const struct asn1_decoder d_seqof = { m_seqof, sizeof(m_seqof), (const asn1_action_t *)0 };
static const struct asn1_decoder d_jump = { m_jump, sizeof(m_jump), (const asn1_action_t *)0 };
static const struct asn1_decoder d_act = { m_act, sizeof(m_act), (const asn1_action_t *)0 };
static const struct asn1_decoder d_cond = { m_cond, sizeof(m_cond), (const asn1_action_t *)0 };
static const struct asn1_decoder d_indef = { m_indef, sizeof(m_indef), (const asn1_action_t *)0 };
static const struct asn1_decoder d_setof = { m_setof, sizeof(m_setof), (const asn1_action_t *)0 };
static const struct asn1_decoder d_overrun = { m_overrun, sizeof(m_overrun), (const asn1_action_t *)0 };
static const struct asn1_decoder d_jumpover = { m_jumpover, sizeof(m_jumpover), (const asn1_action_t *)0 };
static const struct asn1_decoder d_consunder = { m_consunder, sizeof(m_consunder), (const asn1_action_t *)0 };
static const struct asn1_decoder d_jumpunder = { m_jumpunder, sizeof(m_jumpunder), (const asn1_action_t *)0 };
static const struct asn1_decoder d_reserved = { m_reserved, sizeof(m_reserved), (const asn1_action_t *)0 };

/* machines with actions: reuse the real grammar action tables for the
   hand-crafted machines is unnecessary — pass NULL actions only where no
   ACT op fires; for m_act use a tiny table */
static int act0(void *c, size_t h, unsigned char t, const void *v, size_t l){ (void)c; mix(0xA0); mix(h); mix(t); mix(l); const unsigned char *p=v; for(size_t i=0;i<l&&i<16;i++) mix(p[i]); return 0; }
static int act1(void *c, size_t h, unsigned char t, const void *v, size_t l){ (void)c; mix(0xA1); mix(h); mix(t); mix(l); return 0; }
static int act2(void *c, size_t h, unsigned char t, const void *v, size_t l){ (void)c; mix(0xA2); mix(h); mix(t); mix(l); return 0; }
static const asn1_action_t tiny_actions[3] = { act0, act1, act2 };
static const struct asn1_decoder d_act_tiny = { m_act, sizeof(m_act), tiny_actions };

