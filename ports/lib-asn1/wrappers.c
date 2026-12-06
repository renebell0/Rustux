/* lib/asn1_decoder.c differential port — physically inlined single file
 * (maple-tree/btree convention so the size gate counts the real unit).
 * Parts: shim headers, verbatim decoder core, asn1_compiler-generated
 * machines for the five crypto/asymmetric_keys grammars, hand-crafted
 * edge machines, harness. Regenerate machines via gen-machines notes
 * in HANDOVER. */
#include <stdint.h>
#include <string.h>
#include "include/linux/types.h"
#include "include/linux/kernel.h"
#include "include/linux/errno.h"
#include "include/linux/asn1_decoder.h"
#include "include/linux/asn1_ber_bytecode.h"

/* lib/asn1_decoder.c — verbatim decoder body (includes replaced by shims).
   The action table is provided by the harness; asn1_act_rec records calls. */


static const unsigned char asn1_op_lengths[ASN1_OP__NR] = {
	/*					OPC TAG JMP ACT */
	[ASN1_OP_MATCH]				= 1 + 1,
	[ASN1_OP_MATCH_OR_SKIP]			= 1 + 1,
	[ASN1_OP_MATCH_ACT]			= 1 + 1     + 1,
	[ASN1_OP_MATCH_ACT_OR_SKIP]		= 1 + 1     + 1,
	[ASN1_OP_MATCH_JUMP]			= 1 + 1 + 1,
	[ASN1_OP_MATCH_JUMP_OR_SKIP]		= 1 + 1 + 1,
	[ASN1_OP_MATCH_ANY]			= 1,
	[ASN1_OP_MATCH_ANY_OR_SKIP]		= 1,
	[ASN1_OP_MATCH_ANY_ACT]			= 1         + 1,
	[ASN1_OP_MATCH_ANY_ACT_OR_SKIP]		= 1         + 1,
	[ASN1_OP_COND_MATCH_OR_SKIP]		= 1 + 1,
	[ASN1_OP_COND_MATCH_ACT_OR_SKIP]	= 1 + 1     + 1,
	[ASN1_OP_COND_MATCH_JUMP_OR_SKIP]	= 1 + 1 + 1,
	[ASN1_OP_COND_MATCH_ANY]		= 1,
	[ASN1_OP_COND_MATCH_ANY_OR_SKIP]	= 1,
	[ASN1_OP_COND_MATCH_ANY_ACT]		= 1         + 1,
	[ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP]	= 1         + 1,
	[ASN1_OP_COND_FAIL]			= 1,
	[ASN1_OP_COMPLETE]			= 1,
	[ASN1_OP_ACT]				= 1         + 1,
	[ASN1_OP_MAYBE_ACT]			= 1         + 1,
	[ASN1_OP_RETURN]			= 1,
	[ASN1_OP_END_SEQ]			= 1,
	[ASN1_OP_END_SEQ_OF]			= 1     + 1,
	[ASN1_OP_END_SET]			= 1,
	[ASN1_OP_END_SET_OF]			= 1     + 1,
	[ASN1_OP_END_SEQ_ACT]			= 1         + 1,
	[ASN1_OP_END_SEQ_OF_ACT]		= 1     + 1 + 1,
	[ASN1_OP_END_SET_ACT]			= 1         + 1,
	[ASN1_OP_END_SET_OF_ACT]		= 1     + 1 + 1,
};

/*
 * Find the length of an indefinite length object
 * @data: The data buffer
 * @datalen: The end of the innermost containing element in the buffer
 * @_dp: The data parse cursor (updated before returning)
 * @_len: Where to return the size of the element.
 * @_errmsg: Where to return a pointer to an error message on error
 */
static int asn1_find_indefinite_length(const unsigned char *data, size_t datalen,
				       size_t *_dp, size_t *_len,
				       const char **_errmsg)
{
	unsigned char tag, tmp;
	size_t dp = *_dp, len, n;
	int indef_level = 1;

next_tag:
	if (unlikely(datalen - dp < 2)) {
		if (datalen == dp)
			goto missing_eoc;
		goto data_overrun_error;
	}

	/* Extract a tag from the data */
	tag = data[dp++];
	if (tag == ASN1_EOC) {
		/* It appears to be an EOC. */
		if (data[dp++] != 0)
			goto invalid_eoc;
		if (--indef_level <= 0) {
			*_len = dp - *_dp;
			*_dp = dp;
			return 0;
		}
		goto next_tag;
	}

	if (unlikely((tag & 0x1f) == ASN1_LONG_TAG)) {
		do {
			if (unlikely(datalen - dp < 2))
				goto data_overrun_error;
			tmp = data[dp++];
		} while (tmp & 0x80);
	}

	/* Extract the length */
	len = data[dp++];
	if (len <= 0x7f)
		goto check_length;

	if (unlikely(len == ASN1_INDEFINITE_LENGTH)) {
		/* Indefinite length */
		if (unlikely((tag & ASN1_CONS_BIT) == ASN1_PRIM << 5))
			goto indefinite_len_primitive;
		indef_level++;
		goto next_tag;
	}

	n = len - 0x80;
	if (unlikely(n > sizeof(len) - 1))
		goto length_too_long;
	if (unlikely(n > datalen - dp))
		goto data_overrun_error;
	len = 0;
	for (; n > 0; n--) {
		len <<= 8;
		len |= data[dp++];
	}
check_length:
	if (len > datalen - dp)
		goto data_overrun_error;
	dp += len;
	goto next_tag;

length_too_long:
	*_errmsg = "Unsupported length";
	goto error;
indefinite_len_primitive:
	*_errmsg = "Indefinite len primitive not permitted";
	goto error;
invalid_eoc:
	*_errmsg = "Invalid length EOC";
	goto error;
data_overrun_error:
	*_errmsg = "Data overrun error";
	goto error;
missing_eoc:
	*_errmsg = "Missing EOC in indefinite len cons";
error:
	*_dp = dp;
	return -1;
}

/**
 * asn1_ber_decoder - Decoder BER/DER/CER ASN.1 according to pattern
 * @decoder: The decoder definition (produced by asn1_compiler)
 * @context: The caller's context (to be passed to the action functions)
 * @data: The encoded data
 * @datalen: The size of the encoded data
 *
 * Decode BER/DER/CER encoded ASN.1 data according to a bytecode pattern
 * produced by asn1_compiler.  Action functions are called on marked tags to
 * allow the caller to retrieve significant data.
 *
 * LIMITATIONS:
 *
 * To keep down the amount of stack used by this function, the following limits
 * have been imposed:
 *
 *  (1) This won't handle datalen > 65535 without increasing the size of the
 *	cons stack elements and length_too_long checking.
 *
 *  (2) The stack of constructed types is 10 deep.  If the depth of non-leaf
 *	constructed types exceeds this, the decode will fail.
 *
 *  (3) The SET type (not the SET OF type) isn't really supported as tracking
 *	what members of the set have been seen is a pain.
 */
static int asn1_ber_decoder(const struct asn1_decoder *decoder,
		     void *context,
		     const unsigned char *data,
		     size_t datalen)
{
	const unsigned char *machine = decoder->machine;
	const asn1_action_t *actions = decoder->actions;
	size_t machlen = decoder->machlen;
	enum asn1_opcode op;
	unsigned char tag = 0, csp = 0, jsp = 0, optag = 0, hdr = 0;
	const char *errmsg;
	size_t pc = 0, dp = 0, tdp = 0, len = 0;
	int ret;

	unsigned char flags = 0;
#define FLAG_INDEFINITE_LENGTH	0x01
#define FLAG_MATCHED		0x02
#define FLAG_LAST_MATCHED	0x04 /* Last tag matched */
#define FLAG_CONS		0x20 /* Corresponds to CONS bit in the opcode tag
				      * - ie. whether or not we are going to parse
				      *   a compound type.
				      */

#define NR_CONS_STACK 10
	unsigned short cons_dp_stack[NR_CONS_STACK];
	unsigned short cons_datalen_stack[NR_CONS_STACK];
	unsigned char cons_hdrlen_stack[NR_CONS_STACK];
#define NR_JUMP_STACK 10
	unsigned char jump_stack[NR_JUMP_STACK];

	if (datalen > 65535)
		return -EMSGSIZE;

next_op:
	pr_debug("next_op: pc=\e[32m%zu\e[m/%zu dp=\e[33m%zu\e[m/%zu C=%d J=%d\n",
		 pc, machlen, dp, datalen, csp, jsp);
	if (unlikely(pc >= machlen))
		goto machine_overrun_error;
	op = machine[pc];
	if (unlikely(pc + asn1_op_lengths[op] > machlen))
		goto machine_overrun_error;

	/* If this command is meant to match a tag, then do that before
	 * evaluating the command.
	 */
	if (op <= ASN1_OP__MATCHES_TAG) {
		unsigned char tmp;

		/* Skip conditional matches if possible */
		if ((op & ASN1_OP_MATCH__COND && flags & FLAG_MATCHED) ||
		    (op & ASN1_OP_MATCH__SKIP && dp == datalen)) {
			flags &= ~FLAG_LAST_MATCHED;
			pc += asn1_op_lengths[op];
			goto next_op;
		}

		flags = 0;
		hdr = 2;

		/* Extract a tag from the data */
		if (unlikely(datalen - dp < 2))
			goto data_overrun_error;
		tag = data[dp++];
		if (unlikely((tag & 0x1f) == ASN1_LONG_TAG))
			goto long_tag_not_supported;

		if (op & ASN1_OP_MATCH__ANY) {
			pr_debug("- any %02x\n", tag);
		} else {
			/* Extract the tag from the machine
			 * - Either CONS or PRIM are permitted in the data if
			 *   CONS is not set in the op stream, otherwise CONS
			 *   is mandatory.
			 */
			optag = machine[pc + 1];
			flags |= optag & FLAG_CONS;

			/* Determine whether the tag matched */
			tmp = optag ^ tag;
			tmp &= ~(optag & ASN1_CONS_BIT);
			pr_debug("- match? %02x %02x %02x\n", tag, optag, tmp);
			if (tmp != 0) {
				/* All odd-numbered tags are MATCH_OR_SKIP. */
				if (op & ASN1_OP_MATCH__SKIP) {
					pc += asn1_op_lengths[op];
					dp--;
					goto next_op;
				}
				goto tag_mismatch;
			}
		}
		flags |= FLAG_MATCHED;

		len = data[dp++];
		if (len > 0x7f) {
			if (unlikely(len == ASN1_INDEFINITE_LENGTH)) {
				/* Indefinite length */
				if (unlikely(!(tag & ASN1_CONS_BIT)))
					goto indefinite_len_primitive;
				flags |= FLAG_INDEFINITE_LENGTH;
				if (unlikely(2 > datalen - dp))
					goto data_overrun_error;
			} else {
				int n = len - 0x80;
				if (unlikely(n > 2))
					goto length_too_long;
				if (unlikely(n > datalen - dp))
					goto data_overrun_error;
				hdr += n;
				for (len = 0; n > 0; n--) {
					len <<= 8;
					len |= data[dp++];
				}
				if (unlikely(len > datalen - dp))
					goto data_overrun_error;
			}
		} else {
			if (unlikely(len > datalen - dp))
				goto data_overrun_error;
		}

		if (flags & FLAG_CONS) {
			/* For expected compound forms, we stack the positions
			 * of the start and end of the data.
			 */
			if (unlikely(csp >= NR_CONS_STACK))
				goto cons_stack_overflow;
			cons_dp_stack[csp] = dp;
			cons_hdrlen_stack[csp] = hdr;
			if (!(flags & FLAG_INDEFINITE_LENGTH)) {
				cons_datalen_stack[csp] = datalen;
				datalen = dp + len;
			} else {
				cons_datalen_stack[csp] = 0;
			}
			csp++;
		}

		pr_debug("- TAG: %02x %zu%s\n",
			 tag, len, flags & FLAG_CONS ? " CONS" : "");
		tdp = dp;
	}

	/* Decide how to handle the operation */
	switch (op) {
	case ASN1_OP_MATCH:
	case ASN1_OP_MATCH_OR_SKIP:
	case ASN1_OP_MATCH_ACT:
	case ASN1_OP_MATCH_ACT_OR_SKIP:
	case ASN1_OP_MATCH_ANY:
	case ASN1_OP_MATCH_ANY_OR_SKIP:
	case ASN1_OP_MATCH_ANY_ACT:
	case ASN1_OP_MATCH_ANY_ACT_OR_SKIP:
	case ASN1_OP_COND_MATCH_OR_SKIP:
	case ASN1_OP_COND_MATCH_ACT_OR_SKIP:
	case ASN1_OP_COND_MATCH_ANY:
	case ASN1_OP_COND_MATCH_ANY_OR_SKIP:
	case ASN1_OP_COND_MATCH_ANY_ACT:
	case ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP:

		if (!(flags & FLAG_CONS)) {
			if (flags & FLAG_INDEFINITE_LENGTH) {
				size_t tmp = dp;

				ret = asn1_find_indefinite_length(
					data, datalen, &tmp, &len, &errmsg);
				if (ret < 0)
					goto error;
			}
			pr_debug("- LEAF: %zu\n", len);
		}

		if (op & ASN1_OP_MATCH__ACT) {
			unsigned char act;

			if (op & ASN1_OP_MATCH__ANY)
				act = machine[pc + 1];
			else
				act = machine[pc + 2];
			ret = actions[act](context, hdr, tag, data + dp, len);
			if (ret < 0)
				return ret;
		}

		if (!(flags & FLAG_CONS))
			dp += len;
		pc += asn1_op_lengths[op];
		goto next_op;

	case ASN1_OP_MATCH_JUMP:
	case ASN1_OP_MATCH_JUMP_OR_SKIP:
	case ASN1_OP_COND_MATCH_JUMP_OR_SKIP:
		pr_debug("- MATCH_JUMP\n");
		if (unlikely(jsp == NR_JUMP_STACK))
			goto jump_stack_overflow;
		jump_stack[jsp++] = pc + asn1_op_lengths[op];
		pc = machine[pc + 2];
		goto next_op;

	case ASN1_OP_COND_FAIL:
		if (unlikely(!(flags & FLAG_MATCHED)))
			goto tag_mismatch;
		pc += asn1_op_lengths[op];
		goto next_op;

	case ASN1_OP_COMPLETE:
		if (unlikely(jsp != 0 || csp != 0)) {
			pr_err("ASN.1 decoder error: Stacks not empty at completion (%u, %u)\n",
			       jsp, csp);
			return -EBADMSG;
		}
		return 0;

	case ASN1_OP_END_SET:
	case ASN1_OP_END_SET_ACT:
		if (unlikely(!(flags & FLAG_MATCHED)))
			goto tag_mismatch;
		fallthrough;

	case ASN1_OP_END_SEQ:
	case ASN1_OP_END_SET_OF:
	case ASN1_OP_END_SEQ_OF:
	case ASN1_OP_END_SEQ_ACT:
	case ASN1_OP_END_SET_OF_ACT:
	case ASN1_OP_END_SEQ_OF_ACT:
		if (unlikely(csp <= 0))
			goto cons_stack_underflow;
		csp--;
		tdp = cons_dp_stack[csp];
		hdr = cons_hdrlen_stack[csp];
		len = datalen;
		datalen = cons_datalen_stack[csp];
		pr_debug("- end cons t=%zu dp=%zu l=%zu/%zu\n",
			 tdp, dp, len, datalen);
		if (datalen == 0) {
			/* Indefinite length - check for the EOC. */
			datalen = len;
			if (unlikely(datalen - dp < 2))
				goto data_overrun_error;
			if (data[dp++] != 0) {
				if (op & ASN1_OP_END__OF) {
					dp--;
					csp++;
					pc = machine[pc + 1];
					pr_debug("- continue\n");
					goto next_op;
				}
				goto missing_eoc;
			}
			if (data[dp++] != 0)
				goto invalid_eoc;
			len = dp - tdp - 2;
		} else {
			if (dp < len && (op & ASN1_OP_END__OF)) {
				datalen = len;
				csp++;
				pc = machine[pc + 1];
				pr_debug("- continue\n");
				goto next_op;
			}
			if (dp != len)
				goto cons_length_error;
			len -= tdp;
			pr_debug("- cons len l=%zu d=%zu\n", len, dp - tdp);
		}

		if (op & ASN1_OP_END__ACT) {
			unsigned char act;
			if (op & ASN1_OP_END__OF)
				act = machine[pc + 2];
			else
				act = machine[pc + 1];
			ret = actions[act](context, hdr, 0, data + tdp, len);
			if (ret < 0)
				return ret;
		}
		pc += asn1_op_lengths[op];
		goto next_op;

	case ASN1_OP_MAYBE_ACT:
		if (!(flags & FLAG_LAST_MATCHED)) {
			pc += asn1_op_lengths[op];
			goto next_op;
		}
		fallthrough;

	case ASN1_OP_ACT:
		ret = actions[machine[pc + 1]](context, hdr, tag, data + tdp, len);
		if (ret < 0)
			return ret;
		pc += asn1_op_lengths[op];
		goto next_op;

	case ASN1_OP_RETURN:
		if (unlikely(jsp <= 0))
			goto jump_stack_underflow;
		pc = jump_stack[--jsp];
		flags |= FLAG_MATCHED | FLAG_LAST_MATCHED;
		goto next_op;

	default:
		break;
	}

	/* Shouldn't reach here */
	pr_err("ASN.1 decoder error: Found reserved opcode (%u) pc=%zu\n",
	       op, pc);
	return -EBADMSG;

data_overrun_error:
	errmsg = "Data overrun error";
	goto error;
machine_overrun_error:
	errmsg = "Machine overrun error";
	goto error;
jump_stack_underflow:
	errmsg = "Jump stack underflow";
	goto error;
jump_stack_overflow:
	errmsg = "Jump stack overflow";
	goto error;
cons_stack_underflow:
	errmsg = "Cons stack underflow";
	goto error;
cons_stack_overflow:
	errmsg = "Cons stack overflow";
	goto error;
cons_length_error:
	errmsg = "Cons length error";
	goto error;
missing_eoc:
	errmsg = "Missing EOC in indefinite len cons";
	goto error;
invalid_eoc:
	errmsg = "Invalid length EOC";
	goto error;
length_too_long:
	errmsg = "Unsupported length";
	goto error;
indefinite_len_primitive:
	errmsg = "Indefinite len primitive not permitted";
	goto error;
tag_mismatch:
	errmsg = "Unexpected tag";
	goto error;
long_tag_not_supported:
	errmsg = "Long tag not supported";
error:
	pr_debug("\nASN1: %s [m=%zu d=%zu ot=%02x t=%02x l=%zu]\n",
		 errmsg, pc, dp, optag, tag, len);
	return -EBADMSG;
}
EXPORT_SYMBOL_GPL(asn1_ber_decoder);

MODULE_DESCRIPTION("Decoder for ASN.1 BER/DER/CER encoded bytestream");
MODULE_LICENSE("GPL");

/* Generated from linux-ref scripts/asn1_compiler output for the five
 * crypto/asymmetric_keys grammars. Machine arrays verbatim; action
 * tables replaced by per-index recorder stubs. ACT_ names prefixed
 * per grammar to avoid collisions. */

int asn1_act_rec(void *ctx, int act, size_t hdrlen, unsigned char tag, const void *value, size_t vlen);

enum mscode_actions {
	ACT_mscode_mscode_note_content_type = 0,
	ACT_mscode_mscode_note_digest = 1,
	ACT_mscode_mscode_note_digest_algo = 2,
	NR__mscode_actions = 3
};
static const unsigned char mscode_machine[] = {
	// MSCode
	[   0] = ASN1_OP_MATCH,
	[   1] = _tag(UNIV, CONS, SEQ),
	[   2] =  ASN1_OP_MATCH,		// type
	[   3] =  _tag(UNIV, CONS, SEQ),
	// ContentType
	[   4] =   ASN1_OP_MATCH_ACT,
	[   5] =   _tag(UNIV, PRIM, OID),
	[   6] =   _action(ACT_mscode_mscode_note_content_type),
	[   7] =   ASN1_OP_MATCH_ANY,		// parameters
	[   8] =  ASN1_OP_END_SEQ,
	[   9] =  ASN1_OP_MATCH,		// content
	[  10] =  _tag(UNIV, CONS, SEQ),
	// DigestAlgorithmIdentifier
	[  11] =   ASN1_OP_MATCH,
	[  12] =   _tag(UNIV, CONS, SEQ),
	[  13] =    ASN1_OP_MATCH_ACT,		// algorithm
	[  14] =    _tag(UNIV, PRIM, OID),
	[  15] =    _action(ACT_mscode_mscode_note_digest_algo),
	[  16] =    ASN1_OP_MATCH_ANY_OR_SKIP,		// parameters
	[  17] =   ASN1_OP_END_SEQ,
	[  18] =   ASN1_OP_MATCH_ACT,		// digest
	[  19] =   _tag(UNIV, PRIM, OTS),
	[  20] =   _action(ACT_mscode_mscode_note_digest),
	[  21] =  ASN1_OP_END_SEQ,
	[  22] = ASN1_OP_END_SEQ,
	[  23] = ASN1_OP_COMPLETE,
};
#define MSCODE_NR_ACTIONS 3
static int mscode_act_0(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 0, hdrlen, tag, value, vlen); }
static int mscode_act_1(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 1, hdrlen, tag, value, vlen); }
static int mscode_act_2(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 2, hdrlen, tag, value, vlen); }
static const asn1_action_t mscode_actions[MSCODE_NR_ACTIONS] = { mscode_act_0, mscode_act_1, mscode_act_2 };
static const struct asn1_decoder mscode_decoder = {
	.machine = mscode_machine,
	.machlen = sizeof(mscode_machine),
	.actions = mscode_actions,
};

enum pkcs7_actions {
	ACT_pkcs7_pkcs7_check_content_type = 0,
	ACT_pkcs7_pkcs7_extract_cert = 1,
	ACT_pkcs7_pkcs7_note_OID = 2,
	ACT_pkcs7_pkcs7_note_certificate_list = 3,
	ACT_pkcs7_pkcs7_note_content = 4,
	ACT_pkcs7_pkcs7_note_data = 5,
	ACT_pkcs7_pkcs7_note_signed_info = 6,
	ACT_pkcs7_pkcs7_note_signeddata_version = 7,
	ACT_pkcs7_pkcs7_note_signerinfo_version = 8,
	ACT_pkcs7_pkcs7_sig_note_authenticated_attr = 9,
	ACT_pkcs7_pkcs7_sig_note_digest_algo = 10,
	ACT_pkcs7_pkcs7_sig_note_issuer = 11,
	ACT_pkcs7_pkcs7_sig_note_pkey_algo = 12,
	ACT_pkcs7_pkcs7_sig_note_serial = 13,
	ACT_pkcs7_pkcs7_sig_note_set_of_authattrs = 14,
	ACT_pkcs7_pkcs7_sig_note_signature = 15,
	ACT_pkcs7_pkcs7_sig_note_skid = 16,
	NR__pkcs7_actions = 17
};
static const unsigned char pkcs7_machine[] = {
	// PKCS7ContentInfo
	[   0] = ASN1_OP_MATCH,
	[   1] = _tag(UNIV, CONS, SEQ),
	// ContentType
	[   2] =  ASN1_OP_MATCH_ACT,
	[   3] =  _tag(UNIV, PRIM, OID),
	[   4] =  _action(ACT_pkcs7_pkcs7_note_OID),
	[   5] =  ASN1_OP_ACT,
	[   6] =  _action(ACT_pkcs7_pkcs7_check_content_type),
	[   7] =  ASN1_OP_MATCH_JUMP_OR_SKIP,		// content
	[   8] =  _tagn(CONT, CONS,  0),
	[   9] =  _jump_target(12),
	[  10] = ASN1_OP_END_SEQ,
	[  11] = ASN1_OP_COMPLETE,

	// SignedData
	[  12] =  ASN1_OP_MATCH,
	[  13] =  _tag(UNIV, CONS, SEQ),
	[  14] =   ASN1_OP_MATCH_ACT,		// version
	[  15] =   _tag(UNIV, PRIM, INT),
	[  16] =   _action(ACT_pkcs7_pkcs7_note_signeddata_version),
	// DigestAlgorithmIdentifiers
	[  17] =   ASN1_OP_MATCH_JUMP_OR_SKIP,		// daSet
	[  18] =   _tag(UNIV, CONS, SET),
	[  19] =   _jump_target(61),
	[  20] =   ASN1_OP_COND_MATCH_JUMP_OR_SKIP,		// daSequence
	[  21] =   _tag(UNIV, CONS, SEQ),
	[  22] =   _jump_target(67),
	[  23] =   ASN1_OP_COND_FAIL,
	// ContentInfo
	[  24] =   ASN1_OP_MATCH,
	[  25] =   _tag(UNIV, CONS, SEQ),
	// ContentType
	[  26] =    ASN1_OP_MATCH_ACT,
	[  27] =    _tag(UNIV, PRIM, OID),
	[  28] =    _action(ACT_pkcs7_pkcs7_note_OID),
	[  29] =    ASN1_OP_ACT,
	[  30] =    _action(ACT_pkcs7_pkcs7_note_OID),
	[  31] =    ASN1_OP_MATCH_JUMP_OR_SKIP,		// content
	[  32] =    _tagn(CONT, CONS,  0),
	[  33] =    _jump_target(73),
	[  34] =   ASN1_OP_END_SEQ,
	[  35] =   ASN1_OP_ACT,
	[  36] =   _action(ACT_pkcs7_pkcs7_note_content),
	// ExtendedCertificatesAndCertificates
	[  37] =   ASN1_OP_MATCH_JUMP_OR_SKIP,		// certSet
	[  38] =   _tagn(CONT, CONS,  0),
	[  39] =   _jump_target(77),		// --> ExtendedCertificatesAndCertificates
	// Certificates
	[  40] =   ASN1_OP_COND_MATCH_JUMP_OR_SKIP,		// certSequence
	[  41] =   _tagn(CONT, CONS,  2),
	[  42] =   _jump_target(85),		// --> Certificates
	[  43] =   ASN1_OP_ACT,
	[  44] =   _action(ACT_pkcs7_pkcs7_note_certificate_list),
	// CertificateRevocationLists
	[  45] =   ASN1_OP_MATCH_JUMP_OR_SKIP,		// crlSet
	[  46] =   _tagn(CONT, CONS,  1),
	[  47] =   _jump_target(90),		// --> CertificateRevocationLists
	// CRLSequence
	[  48] =   ASN1_OP_COND_MATCH_JUMP_OR_SKIP,		// crlSequence
	[  49] =   _tagn(CONT, CONS,  3),
	[  50] =   _jump_target(96),		// --> CRLSequence
	// SignerInfos
	[  51] =   ASN1_OP_MATCH_JUMP_OR_SKIP,		// siSet
	[  52] =   _tag(UNIV, CONS, SET),
	[  53] =   _jump_target(102),
	[  54] =   ASN1_OP_COND_MATCH_JUMP_OR_SKIP,		// siSequence
	[  55] =   _tag(UNIV, CONS, SEQ),
	[  56] =   _jump_target(108),
	[  57] =   ASN1_OP_COND_FAIL,
	[  58] =  ASN1_OP_END_SEQ,
	[  59] = ASN1_OP_END_SEQ,
	[  60] = ASN1_OP_RETURN,

	// DigestAlgorithmIdentifier
	[  61] =  ASN1_OP_MATCH_JUMP,
	[  62] =  _tag(UNIV, CONS, SEQ),
	[  63] =  _jump_target(114),		// --> DigestAlgorithmIdentifier
	[  64] = ASN1_OP_END_SET_OF,
	[  65] = _jump_target(61),
	[  66] = ASN1_OP_RETURN,

	// DigestAlgorithmIdentifier
	[  67] =  ASN1_OP_MATCH_JUMP,
	[  68] =  _tag(UNIV, CONS, SEQ),
	[  69] =  _jump_target(114),		// --> DigestAlgorithmIdentifier
	[  70] = ASN1_OP_END_SEQ_OF,
	[  71] = _jump_target(67),
	[  72] = ASN1_OP_RETURN,

	// Data
	[  73] =  ASN1_OP_MATCH_ANY_ACT,
	[  74] =  _action(ACT_pkcs7_pkcs7_note_data),
	[  75] = ASN1_OP_END_SEQ,
	[  76] = ASN1_OP_RETURN,

	// ExtendedCertificateOrCertificate
	// Certificate
	[  77] =  ASN1_OP_MATCH_ANY_ACT_OR_SKIP,
	[  78] =  _action(ACT_pkcs7_pkcs7_extract_cert),
	// ExtendedCertificate
	// Certificate
	[  79] =  ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP,
	[  80] =  _action(ACT_pkcs7_pkcs7_extract_cert),
	[  81] =  ASN1_OP_COND_FAIL,
	[  82] = ASN1_OP_END_SET_OF,
	[  83] = _jump_target(77),
	[  84] = ASN1_OP_RETURN,

	// Certificate
	[  85] =  ASN1_OP_MATCH_ANY_ACT,
	[  86] =  _action(ACT_pkcs7_pkcs7_extract_cert),
	[  87] = ASN1_OP_END_SEQ_OF,
	[  88] = _jump_target(85),
	[  89] = ASN1_OP_RETURN,

	// CertificateList
	[  90] =  ASN1_OP_MATCH_JUMP,
	[  91] =  _tag(UNIV, CONS, SEQ),
	[  92] =  _jump_target(120),		// --> CertificateList
	[  93] = ASN1_OP_END_SET_OF,
	[  94] = _jump_target(90),
	[  95] = ASN1_OP_RETURN,

	// CertificateList
	[  96] =  ASN1_OP_MATCH_JUMP,
	[  97] =  _tag(UNIV, CONS, SEQ),
	[  98] =  _jump_target(120),		// --> CertificateList
	[  99] = ASN1_OP_END_SEQ_OF,
	[ 100] = _jump_target(96),
	[ 101] = ASN1_OP_RETURN,

	// SignerInfo
	[ 102] =  ASN1_OP_MATCH_JUMP,
	[ 103] =  _tag(UNIV, CONS, SEQ),
	[ 104] =  _jump_target(125),		// --> SignerInfo
	[ 105] = ASN1_OP_END_SET_OF,
	[ 106] = _jump_target(102),
	[ 107] = ASN1_OP_RETURN,

	// SignerInfo
	[ 108] =  ASN1_OP_MATCH_JUMP,
	[ 109] =  _tag(UNIV, CONS, SEQ),
	[ 110] =  _jump_target(125),		// --> SignerInfo
	[ 111] = ASN1_OP_END_SEQ_OF,
	[ 112] = _jump_target(108),
	[ 113] = ASN1_OP_RETURN,

	[ 114] =  ASN1_OP_MATCH_ACT,		// algorithm
	[ 115] =  _tag(UNIV, PRIM, OID),
	[ 116] =  _action(ACT_pkcs7_pkcs7_note_OID),
	[ 117] =  ASN1_OP_MATCH_ANY_OR_SKIP,		// parameters
	[ 118] = ASN1_OP_END_SEQ,
	[ 119] = ASN1_OP_RETURN,

	// Certificate
	[ 120] =  ASN1_OP_MATCH_ANY_ACT,
	[ 121] =  _action(ACT_pkcs7_pkcs7_extract_cert),
	[ 122] = ASN1_OP_END_SEQ_OF,
	[ 123] = _jump_target(120),
	[ 124] = ASN1_OP_RETURN,

	[ 125] =  ASN1_OP_MATCH_ACT,		// version
	[ 126] =  _tag(UNIV, PRIM, INT),
	[ 127] =  _action(ACT_pkcs7_pkcs7_note_signerinfo_version),
	// SignerIdentifier
	// IssuerAndSerialNumber
	[ 128] =  ASN1_OP_MATCH_JUMP_OR_SKIP,		// issuerAndSerialNumber
	[ 129] =  _tag(UNIV, CONS, SEQ),
	[ 130] =  _jump_target(169),		// --> IssuerAndSerialNumber
	// SubjectKeyIdentifier
	[ 131] =  ASN1_OP_COND_MATCH_ACT_OR_SKIP,		// subjectKeyIdentifier
	[ 132] =  _tagn(CONT, PRIM,  0),
	[ 133] =  _action(ACT_pkcs7_pkcs7_sig_note_skid),
	[ 134] =  ASN1_OP_COND_FAIL,
	// DigestAlgorithmIdentifier
	[ 135] =  ASN1_OP_MATCH_JUMP,
	[ 136] =  _tag(UNIV, CONS, SEQ),
	[ 137] =  _jump_target(114),		// --> DigestAlgorithmIdentifier
	[ 138] =  ASN1_OP_ACT,
	[ 139] =  _action(ACT_pkcs7_pkcs7_sig_note_digest_algo),
	// SetOfAuthenticatedAttribute
	[ 140] =  ASN1_OP_MATCH_JUMP_OR_SKIP,		// aaSet
	[ 141] =  _tagn(CONT, CONS,  0),
	[ 142] =  _jump_target(192),		// --> SetOfAuthenticatedAttribute
	[ 143] =  ASN1_OP_MAYBE_ACT,
	[ 144] =  _action(ACT_pkcs7_pkcs7_sig_note_set_of_authattrs),
	[ 145] =  ASN1_OP_COND_MATCH_JUMP_OR_SKIP,		// aaSequence
	[ 146] =  _tagn(CONT, CONS,  2),
	[ 147] =  _jump_target(198),
	// DigestEncryptionAlgorithmIdentifier
	[ 148] =  ASN1_OP_MATCH,
	[ 149] =  _tag(UNIV, CONS, SEQ),
	[ 150] =   ASN1_OP_MATCH_ACT,		// algorithm
	[ 151] =   _tag(UNIV, PRIM, OID),
	[ 152] =   _action(ACT_pkcs7_pkcs7_note_OID),
	[ 153] =   ASN1_OP_MATCH_ANY_OR_SKIP,		// parameters
	[ 154] =  ASN1_OP_END_SEQ,
	[ 155] =  ASN1_OP_ACT,
	[ 156] =  _action(ACT_pkcs7_pkcs7_sig_note_pkey_algo),
	// EncryptedDigest
	[ 157] =  ASN1_OP_MATCH_ACT,
	[ 158] =  _tag(UNIV, PRIM, OTS),
	[ 159] =  _action(ACT_pkcs7_pkcs7_sig_note_signature),
	[ 160] =  ASN1_OP_MATCH_JUMP_OR_SKIP,		// uaSet
	[ 161] =  _tagn(CONT, CONS,  1),
	[ 162] =  _jump_target(207),
	[ 163] =  ASN1_OP_COND_MATCH_JUMP_OR_SKIP,		// uaSequence
	[ 164] =  _tagn(CONT, CONS,  3),
	[ 165] =  _jump_target(213),
	[ 166] = ASN1_OP_END_SEQ_ACT,
	[ 167] = _action(ACT_pkcs7_pkcs7_note_signed_info),
	[ 168] = ASN1_OP_RETURN,

	// Name
	[ 169] =  ASN1_OP_MATCH,
	[ 170] =  _tag(UNIV, CONS, SEQ),
	// RelativeDistinguishedName
	[ 171] =   ASN1_OP_MATCH,
	[ 172] =   _tag(UNIV, CONS, SET),
	// AttributeValueAssertion
	[ 173] =    ASN1_OP_MATCH,
	[ 174] =    _tag(UNIV, CONS, SEQ),
	[ 175] =     ASN1_OP_MATCH_ACT,		// attributeType
	[ 176] =     _tag(UNIV, PRIM, OID),
	[ 177] =     _action(ACT_pkcs7_pkcs7_note_OID),
	[ 178] =     ASN1_OP_MATCH_ANY,		// attributeValue
	[ 179] =    ASN1_OP_END_SEQ,
	[ 180] =   ASN1_OP_END_SET_OF,
	[ 181] =   _jump_target(173),
	[ 182] =  ASN1_OP_END_SEQ_OF,
	[ 183] =  _jump_target(171),
	[ 184] =  ASN1_OP_ACT,
	[ 185] =  _action(ACT_pkcs7_pkcs7_sig_note_issuer),
	// CertificateSerialNumber
	[ 186] =  ASN1_OP_MATCH,
	[ 187] =  _tag(UNIV, PRIM, INT),
	[ 188] =  ASN1_OP_ACT,
	[ 189] =  _action(ACT_pkcs7_pkcs7_sig_note_serial),
	[ 190] = ASN1_OP_END_SEQ,
	[ 191] = ASN1_OP_RETURN,

	// AuthenticatedAttribute
	[ 192] =  ASN1_OP_MATCH_JUMP,
	[ 193] =  _tag(UNIV, CONS, SEQ),
	[ 194] =  _jump_target(219),		// --> AuthenticatedAttribute
	[ 195] = ASN1_OP_END_SET_OF,
	[ 196] = _jump_target(192),
	[ 197] = ASN1_OP_RETURN,

	[ 198] =  ASN1_OP_MATCH,		// aaSequence
	[ 199] =  _tag(UNIV, CONS, SEQ),
	// AuthenticatedAttribute
	[ 200] =   ASN1_OP_MATCH_JUMP,
	[ 201] =   _tag(UNIV, CONS, SEQ),
	[ 202] =   _jump_target(219),		// --> AuthenticatedAttribute
	[ 203] =  ASN1_OP_END_SEQ_OF,
	[ 204] =  _jump_target(200),
	[ 205] = ASN1_OP_END_SEQ,
	[ 206] = ASN1_OP_RETURN,

	// UnauthenticatedAttribute
	[ 207] =  ASN1_OP_MATCH_JUMP,
	[ 208] =  _tag(UNIV, CONS, SEQ),
	[ 209] =  _jump_target(230),		// --> UnauthenticatedAttribute
	[ 210] = ASN1_OP_END_SET_OF,
	[ 211] = _jump_target(207),
	[ 212] = ASN1_OP_RETURN,

	// UnauthenticatedAttribute
	[ 213] =  ASN1_OP_MATCH_JUMP,
	[ 214] =  _tag(UNIV, CONS, SEQ),
	[ 215] =  _jump_target(230),		// --> UnauthenticatedAttribute
	[ 216] = ASN1_OP_END_SEQ_OF,
	[ 217] = _jump_target(213),
	[ 218] = ASN1_OP_RETURN,

	[ 219] =  ASN1_OP_MATCH_ACT,		// type
	[ 220] =  _tag(UNIV, PRIM, OID),
	[ 221] =  _action(ACT_pkcs7_pkcs7_note_OID),
	[ 222] =  ASN1_OP_MATCH,		// values
	[ 223] =  _tag(UNIV, CONS, SET),
	[ 224] =   ASN1_OP_MATCH_ANY_ACT,
	[ 225] =   _action(ACT_pkcs7_pkcs7_sig_note_authenticated_attr),
	[ 226] =  ASN1_OP_END_SET_OF,
	[ 227] =  _jump_target(224),
	[ 228] = ASN1_OP_END_SEQ,
	[ 229] = ASN1_OP_RETURN,

	[ 230] =  ASN1_OP_MATCH,		// type
	[ 231] =  _tag(UNIV, PRIM, OID),
	[ 232] =  ASN1_OP_MATCH,		// values
	[ 233] =  _tag(UNIV, CONS, SET),
	[ 234] =   ASN1_OP_MATCH_ANY,
	[ 235] =  ASN1_OP_END_SET_OF,
	[ 236] =  _jump_target(234),
	[ 237] = ASN1_OP_END_SEQ,
	[ 238] = ASN1_OP_RETURN,
};
#define PKCS7_NR_ACTIONS 17
static int pkcs7_act_0(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 0, hdrlen, tag, value, vlen); }
static int pkcs7_act_1(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 1, hdrlen, tag, value, vlen); }
static int pkcs7_act_2(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 2, hdrlen, tag, value, vlen); }
static int pkcs7_act_3(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 3, hdrlen, tag, value, vlen); }
static int pkcs7_act_4(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 4, hdrlen, tag, value, vlen); }
static int pkcs7_act_5(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 5, hdrlen, tag, value, vlen); }
static int pkcs7_act_6(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 6, hdrlen, tag, value, vlen); }
static int pkcs7_act_7(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 7, hdrlen, tag, value, vlen); }
static int pkcs7_act_8(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 8, hdrlen, tag, value, vlen); }
static int pkcs7_act_9(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 9, hdrlen, tag, value, vlen); }
static int pkcs7_act_10(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 10, hdrlen, tag, value, vlen); }
static int pkcs7_act_11(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 11, hdrlen, tag, value, vlen); }
static int pkcs7_act_12(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 12, hdrlen, tag, value, vlen); }
static int pkcs7_act_13(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 13, hdrlen, tag, value, vlen); }
static int pkcs7_act_14(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 14, hdrlen, tag, value, vlen); }
static int pkcs7_act_15(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 15, hdrlen, tag, value, vlen); }
static int pkcs7_act_16(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 16, hdrlen, tag, value, vlen); }
static const asn1_action_t pkcs7_actions[PKCS7_NR_ACTIONS] = { pkcs7_act_0, pkcs7_act_1, pkcs7_act_2, pkcs7_act_3, pkcs7_act_4, pkcs7_act_5, pkcs7_act_6, pkcs7_act_7, pkcs7_act_8, pkcs7_act_9, pkcs7_act_10, pkcs7_act_11, pkcs7_act_12, pkcs7_act_13, pkcs7_act_14, pkcs7_act_15, pkcs7_act_16 };
static const struct asn1_decoder pkcs7_decoder = {
	.machine = pkcs7_machine,
	.machlen = sizeof(pkcs7_machine),
	.actions = pkcs7_actions,
};

enum pkcs8_actions {
	ACT_pkcs8_pkcs8_note_OID = 0,
	ACT_pkcs8_pkcs8_note_algo = 1,
	ACT_pkcs8_pkcs8_note_key = 2,
	ACT_pkcs8_pkcs8_note_version = 3,
	NR__pkcs8_actions = 4
};
static const unsigned char pkcs8_machine[] = {
	// PrivateKeyInfo
	[   0] = ASN1_OP_MATCH,
	[   1] = _tag(UNIV, CONS, SEQ),
	// Version
	[   2] =  ASN1_OP_MATCH_ACT,
	[   3] =  _tag(UNIV, PRIM, INT),
	[   4] =  _action(ACT_pkcs8_pkcs8_note_version),
	// PrivateKeyAlgorithmIdentifier
	// AlgorithmIdentifier
	[   5] =  ASN1_OP_MATCH,
	[   6] =  _tag(UNIV, CONS, SEQ),
	[   7] =   ASN1_OP_MATCH_ACT,		// algorithm
	[   8] =   _tag(UNIV, PRIM, OID),
	[   9] =   _action(ACT_pkcs8_pkcs8_note_OID),
	[  10] =   ASN1_OP_MATCH_ANY_OR_SKIP,		// parameters
	[  11] =  ASN1_OP_END_SEQ,
	[  12] =  ASN1_OP_ACT,
	[  13] =  _action(ACT_pkcs8_pkcs8_note_algo),
	// PrivateKey
	[  14] =  ASN1_OP_MATCH_ACT,
	[  15] =  _tag(UNIV, PRIM, OTS),
	[  16] =  _action(ACT_pkcs8_pkcs8_note_key),
	// Attributes
	[  17] =  ASN1_OP_MATCH_JUMP_OR_SKIP,		// attributes
	[  18] =  _tagn(CONT, CONS,  0),
	[  19] =  _jump_target(22),		// --> Attributes
	[  20] = ASN1_OP_END_SEQ,
	[  21] = ASN1_OP_COMPLETE,

	// Attribute
	[  22] =  ASN1_OP_MATCH_ANY,
	[  23] = ASN1_OP_END_SET_OF,
	[  24] = _jump_target(22),
	[  25] = ASN1_OP_RETURN,
};
#define PKCS8_NR_ACTIONS 4
static int pkcs8_act_0(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 0, hdrlen, tag, value, vlen); }
static int pkcs8_act_1(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 1, hdrlen, tag, value, vlen); }
static int pkcs8_act_2(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 2, hdrlen, tag, value, vlen); }
static int pkcs8_act_3(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 3, hdrlen, tag, value, vlen); }
static const asn1_action_t pkcs8_actions[PKCS8_NR_ACTIONS] = { pkcs8_act_0, pkcs8_act_1, pkcs8_act_2, pkcs8_act_3 };
static const struct asn1_decoder pkcs8_decoder = {
	.machine = pkcs8_machine,
	.machlen = sizeof(pkcs8_machine),
	.actions = pkcs8_actions,
};

enum x509_akid_actions {
	ACT_x509_akid_x509_akid_note_kid = 0,
	ACT_x509_akid_x509_akid_note_name = 1,
	ACT_x509_akid_x509_akid_note_serial = 2,
	ACT_x509_akid_x509_extract_name_segment = 3,
	ACT_x509_akid_x509_note_OID = 4,
	NR__x509_akid_actions = 5
};
static const unsigned char x509_akid_machine[] = {
	// AuthorityKeyIdentifier
	[   0] = ASN1_OP_MATCH,
	[   1] = _tag(UNIV, CONS, SEQ),
	// KeyIdentifier
	[   2] =  ASN1_OP_MATCH_ACT_OR_SKIP,		// keyIdentifier
	[   3] =  _tagn(CONT, PRIM,  0),
	[   4] =  _action(ACT_x509_akid_x509_akid_note_kid),
	// GeneralNames
	[   5] =  ASN1_OP_MATCH_JUMP_OR_SKIP,		// authorityCertIssuer
	[   6] =  _tagn(CONT, CONS,  1),
	[   7] =  _jump_target(13),		// --> GeneralNames
	// CertificateSerialNumber
	[   8] =  ASN1_OP_MATCH_ACT_OR_SKIP,		// authorityCertSerialNumber
	[   9] =  _tagn(CONT, PRIM,  2),
	[  10] =  _action(ACT_x509_akid_x509_akid_note_serial),
	[  11] = ASN1_OP_END_SEQ,
	[  12] = ASN1_OP_COMPLETE,

	// GeneralName
	// OtherName
	[  13] =  ASN1_OP_MATCH_JUMP_OR_SKIP,		// otherName
	[  14] =  _tagn(CONT, CONS,  0),
	[  15] =  _jump_target(39),		// --> OtherName
	[  16] =  ASN1_OP_COND_MATCH_OR_SKIP,		// rfc822Name
	[  17] =  _tagn(CONT, PRIM,  1),
	[  18] =  ASN1_OP_COND_MATCH_OR_SKIP,		// dNSName
	[  19] =  _tagn(CONT, PRIM,  2),
	[  20] =  ASN1_OP_COND_MATCH_JUMP_OR_SKIP,		// x400Address
	[  21] =  _tagn(CONT, CONS,  3),
	[  22] =  _jump_target(47),
	[  23] =  ASN1_OP_COND_MATCH_JUMP_OR_SKIP,		// directoryName
	[  24] =  _tagn(CONT, CONS,  4),
	[  25] =  _jump_target(50),
	// EDIPartyName
	[  26] =  ASN1_OP_COND_MATCH_JUMP_OR_SKIP,		// ediPartyName
	[  27] =  _tagn(CONT, CONS,  5),
	[  28] =  _jump_target(70),		// --> EDIPartyName
	[  29] =  ASN1_OP_COND_MATCH_OR_SKIP,		// uniformResourceIdentifier
	[  30] =  _tagn(CONT, PRIM,  6),
	[  31] =  ASN1_OP_COND_MATCH_OR_SKIP,		// iPAddress
	[  32] =  _tagn(CONT, PRIM,  7),
	[  33] =  ASN1_OP_COND_MATCH_OR_SKIP,		// registeredID
	[  34] =  _tagn(CONT, PRIM,  8),
	[  35] =  ASN1_OP_COND_FAIL,
	[  36] = ASN1_OP_END_SEQ_OF,
	[  37] = _jump_target(13),
	[  38] = ASN1_OP_RETURN,

	[  39] =  ASN1_OP_MATCH,		// type-id
	[  40] =  _tag(UNIV, PRIM, OID),
	[  41] =  ASN1_OP_MATCH,		// value
	[  42] =  _tagn(CONT, CONS,  0),
	[  43] =   ASN1_OP_MATCH_ANY,		// value
	[  44] =  ASN1_OP_END_SEQ,
	[  45] = ASN1_OP_END_SEQ,
	[  46] = ASN1_OP_RETURN,

	[  47] =  ASN1_OP_MATCH_ANY,		// x400Address
	[  48] = ASN1_OP_END_SEQ,
	[  49] = ASN1_OP_RETURN,

	// Name
	[  50] =  ASN1_OP_MATCH,
	[  51] =  _tag(UNIV, CONS, SEQ),
	// RelativeDistinguishedName
	[  52] =   ASN1_OP_MATCH,
	[  53] =   _tag(UNIV, CONS, SET),
	// AttributeValueAssertion
	[  54] =    ASN1_OP_MATCH,
	[  55] =    _tag(UNIV, CONS, SEQ),
	[  56] =     ASN1_OP_MATCH_ACT,		// attributeType
	[  57] =     _tag(UNIV, PRIM, OID),
	[  58] =     _action(ACT_x509_akid_x509_note_OID),
	[  59] =     ASN1_OP_MATCH_ANY_ACT,		// attributeValue
	[  60] =     _action(ACT_x509_akid_x509_extract_name_segment),
	[  61] =    ASN1_OP_END_SEQ,
	[  62] =   ASN1_OP_END_SET_OF,
	[  63] =   _jump_target(54),
	[  64] =  ASN1_OP_END_SEQ_OF,
	[  65] =  _jump_target(52),
	[  66] =  ASN1_OP_ACT,
	[  67] =  _action(ACT_x509_akid_x509_akid_note_name),
	[  68] = ASN1_OP_END_SEQ,
	[  69] = ASN1_OP_RETURN,

	[  70] =  ASN1_OP_MATCH_JUMP_OR_SKIP,		// nameAssigner
	[  71] =  _tagn(CONT, CONS,  0),
	[  72] =  _jump_target(79),
	[  73] =  ASN1_OP_MATCH,		// partyName
	[  74] =  _tagn(CONT, CONS,  1),
	[  75] =   ASN1_OP_MATCH_ANY,		// partyName
	[  76] =  ASN1_OP_END_SEQ,
	[  77] = ASN1_OP_END_SEQ,
	[  78] = ASN1_OP_RETURN,

	[  79] =  ASN1_OP_MATCH_ANY,		// nameAssigner
	[  80] = ASN1_OP_END_SEQ,
	[  81] = ASN1_OP_RETURN,
};
#define X509_AKID_NR_ACTIONS 5
static int x509_akid_act_0(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 0, hdrlen, tag, value, vlen); }
static int x509_akid_act_1(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 1, hdrlen, tag, value, vlen); }
static int x509_akid_act_2(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 2, hdrlen, tag, value, vlen); }
static int x509_akid_act_3(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 3, hdrlen, tag, value, vlen); }
static int x509_akid_act_4(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 4, hdrlen, tag, value, vlen); }
static const asn1_action_t x509_akid_actions[X509_AKID_NR_ACTIONS] = { x509_akid_act_0, x509_akid_act_1, x509_akid_act_2, x509_akid_act_3, x509_akid_act_4 };
static const struct asn1_decoder x509_akid_decoder = {
	.machine = x509_akid_machine,
	.machlen = sizeof(x509_akid_machine),
	.actions = x509_akid_actions,
};

enum x509_actions {
	ACT_x509_x509_extract_key_data = 0,
	ACT_x509_x509_extract_name_segment = 1,
	ACT_x509_x509_note_OID = 2,
	ACT_x509_x509_note_issuer = 3,
	ACT_x509_x509_note_not_after = 4,
	ACT_x509_x509_note_not_before = 5,
	ACT_x509_x509_note_params = 6,
	ACT_x509_x509_note_serial = 7,
	ACT_x509_x509_note_sig_algo = 8,
	ACT_x509_x509_note_signature = 9,
	ACT_x509_x509_note_subject = 10,
	ACT_x509_x509_note_tbs_certificate = 11,
	ACT_x509_x509_process_extension = 12,
	NR__x509_actions = 13
};
static const unsigned char x509_machine[] = {
	// Certificate
	[   0] = ASN1_OP_MATCH,
	[   1] = _tag(UNIV, CONS, SEQ),
	// TBSCertificate
	[   2] =  ASN1_OP_MATCH,
	[   3] =  _tag(UNIV, CONS, SEQ),
	[   4] =   ASN1_OP_MATCH_JUMP_OR_SKIP,		// version
	[   5] =   _tagn(CONT, CONS,  0),
	[   6] =   _jump_target(70),
	// CertificateSerialNumber
	[   7] =   ASN1_OP_MATCH,
	[   8] =   _tag(UNIV, PRIM, INT),
	[   9] =   ASN1_OP_ACT,
	[  10] =   _action(ACT_x509_x509_note_serial),
	// AlgorithmIdentifier
	[  11] =   ASN1_OP_MATCH_JUMP,
	[  12] =   _tag(UNIV, CONS, SEQ),
	[  13] =   _jump_target(74),		// --> AlgorithmIdentifier
	[  14] =   ASN1_OP_ACT,
	[  15] =   _action(ACT_x509_x509_note_sig_algo),
	// Name
	[  16] =   ASN1_OP_MATCH_JUMP,
	[  17] =   _tag(UNIV, CONS, SEQ),
	[  18] =   _jump_target(81),		// --> Name
	[  19] =   ASN1_OP_ACT,
	[  20] =   _action(ACT_x509_x509_note_issuer),
	// Validity
	[  21] =   ASN1_OP_MATCH,
	[  22] =   _tag(UNIV, CONS, SEQ),
	// Time
	[  23] =    ASN1_OP_MATCH_OR_SKIP,		// utcTime
	[  24] =    _tag(UNIV, PRIM, UNITIM),
	[  25] =    ASN1_OP_COND_MATCH_OR_SKIP,		// generalTime
	[  26] =    _tag(UNIV, PRIM, GENTIM),
	[  27] =    ASN1_OP_COND_FAIL,
	[  28] =    ASN1_OP_ACT,
	[  29] =    _action(ACT_x509_x509_note_not_before),
	// Time
	[  30] =    ASN1_OP_MATCH_OR_SKIP,		// utcTime
	[  31] =    _tag(UNIV, PRIM, UNITIM),
	[  32] =    ASN1_OP_COND_MATCH_OR_SKIP,		// generalTime
	[  33] =    _tag(UNIV, PRIM, GENTIM),
	[  34] =    ASN1_OP_COND_FAIL,
	[  35] =    ASN1_OP_ACT,
	[  36] =    _action(ACT_x509_x509_note_not_after),
	[  37] =   ASN1_OP_END_SEQ,
	// Name
	[  38] =   ASN1_OP_MATCH_JUMP,
	[  39] =   _tag(UNIV, CONS, SEQ),
	[  40] =   _jump_target(81),		// --> Name
	[  41] =   ASN1_OP_ACT,
	[  42] =   _action(ACT_x509_x509_note_subject),
	// SubjectPublicKeyInfo
	[  43] =   ASN1_OP_MATCH,
	[  44] =   _tag(UNIV, CONS, SEQ),
	// AlgorithmIdentifier
	[  45] =    ASN1_OP_MATCH_JUMP,
	[  46] =    _tag(UNIV, CONS, SEQ),
	[  47] =    _jump_target(74),		// --> AlgorithmIdentifier
	[  48] =    ASN1_OP_MATCH_ACT,		// subjectPublicKey
	[  49] =    _tag(UNIV, PRIM, BTS),
	[  50] =    _action(ACT_x509_x509_extract_key_data),
	[  51] =   ASN1_OP_END_SEQ,
	// UniqueIdentifier
	[  52] =   ASN1_OP_MATCH_OR_SKIP,		// issuerUniqueID
	[  53] =   _tagn(CONT, PRIM,  1),
	// UniqueIdentifier
	[  54] =   ASN1_OP_MATCH_OR_SKIP,		// subjectUniqueID
	[  55] =   _tagn(CONT, PRIM,  2),
	[  56] =   ASN1_OP_MATCH_JUMP_OR_SKIP,		// extensions
	[  57] =   _tagn(CONT, CONS,  3),
	[  58] =   _jump_target(96),
	[  59] =  ASN1_OP_END_SEQ,
	[  60] =  ASN1_OP_ACT,
	[  61] =  _action(ACT_x509_x509_note_tbs_certificate),
	// AlgorithmIdentifier
	[  62] =  ASN1_OP_MATCH_JUMP,
	[  63] =  _tag(UNIV, CONS, SEQ),
	[  64] =  _jump_target(74),		// --> AlgorithmIdentifier
	[  65] =  ASN1_OP_MATCH_ACT,		// signature
	[  66] =  _tag(UNIV, PRIM, BTS),
	[  67] =  _action(ACT_x509_x509_note_signature),
	[  68] = ASN1_OP_END_SEQ,
	[  69] = ASN1_OP_COMPLETE,

	// Version
	[  70] =  ASN1_OP_MATCH,
	[  71] =  _tag(UNIV, PRIM, INT),
	[  72] = ASN1_OP_END_SEQ,
	[  73] = ASN1_OP_RETURN,

	[  74] =  ASN1_OP_MATCH_ACT,		// algorithm
	[  75] =  _tag(UNIV, PRIM, OID),
	[  76] =  _action(ACT_x509_x509_note_OID),
	[  77] =  ASN1_OP_MATCH_ANY_ACT_OR_SKIP,		// parameters
	[  78] =  _action(ACT_x509_x509_note_params),
	[  79] = ASN1_OP_END_SEQ,
	[  80] = ASN1_OP_RETURN,

	// RelativeDistinguishedName
	[  81] =  ASN1_OP_MATCH,
	[  82] =  _tag(UNIV, CONS, SET),
	// AttributeValueAssertion
	[  83] =   ASN1_OP_MATCH,
	[  84] =   _tag(UNIV, CONS, SEQ),
	[  85] =    ASN1_OP_MATCH_ACT,		// attributeType
	[  86] =    _tag(UNIV, PRIM, OID),
	[  87] =    _action(ACT_x509_x509_note_OID),
	[  88] =    ASN1_OP_MATCH_ANY_ACT,		// attributeValue
	[  89] =    _action(ACT_x509_x509_extract_name_segment),
	[  90] =   ASN1_OP_END_SEQ,
	[  91] =  ASN1_OP_END_SET_OF,
	[  92] =  _jump_target(83),
	[  93] = ASN1_OP_END_SEQ_OF,
	[  94] = _jump_target(81),
	[  95] = ASN1_OP_RETURN,

	// Extensions
	[  96] =  ASN1_OP_MATCH,
	[  97] =  _tag(UNIV, CONS, SEQ),
	// Extension
	[  98] =   ASN1_OP_MATCH,
	[  99] =   _tag(UNIV, CONS, SEQ),
	[ 100] =    ASN1_OP_MATCH_ACT,		// extnid
	[ 101] =    _tag(UNIV, PRIM, OID),
	[ 102] =    _action(ACT_x509_x509_note_OID),
	[ 103] =    ASN1_OP_MATCH_OR_SKIP,		// critical
	[ 104] =    _tag(UNIV, PRIM, BOOL),
	[ 105] =    ASN1_OP_MATCH_ACT,		// extnValue
	[ 106] =    _tag(UNIV, PRIM, OTS),
	[ 107] =    _action(ACT_x509_x509_process_extension),
	[ 108] =   ASN1_OP_END_SEQ,
	[ 109] =  ASN1_OP_END_SEQ_OF,
	[ 110] =  _jump_target(98),
	[ 111] = ASN1_OP_END_SEQ,
	[ 112] = ASN1_OP_RETURN,
};
#define X509_NR_ACTIONS 13
static int x509_act_0(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 0, hdrlen, tag, value, vlen); }
static int x509_act_1(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 1, hdrlen, tag, value, vlen); }
static int x509_act_2(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 2, hdrlen, tag, value, vlen); }
static int x509_act_3(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 3, hdrlen, tag, value, vlen); }
static int x509_act_4(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 4, hdrlen, tag, value, vlen); }
static int x509_act_5(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 5, hdrlen, tag, value, vlen); }
static int x509_act_6(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 6, hdrlen, tag, value, vlen); }
static int x509_act_7(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 7, hdrlen, tag, value, vlen); }
static int x509_act_8(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 8, hdrlen, tag, value, vlen); }
static int x509_act_9(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 9, hdrlen, tag, value, vlen); }
static int x509_act_10(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 10, hdrlen, tag, value, vlen); }
static int x509_act_11(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 11, hdrlen, tag, value, vlen); }
static int x509_act_12(void *ctx, size_t hdrlen, unsigned char tag, const void *value, size_t vlen) { return asn1_act_rec(ctx, 12, hdrlen, tag, value, vlen); }
static const asn1_action_t x509_actions[X509_NR_ACTIONS] = { x509_act_0, x509_act_1, x509_act_2, x509_act_3, x509_act_4, x509_act_5, x509_act_6, x509_act_7, x509_act_8, x509_act_9, x509_act_10, x509_act_11, x509_act_12 };
static const struct asn1_decoder x509_decoder = {
	.machine = x509_machine,
	.machlen = sizeof(x509_machine),
	.actions = x509_actions,
};

/* hand-crafted edge machines (shared by wrappers.c and tests) */
static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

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






/* action recorder: mixes the action index, hdrlen, tag, vlen and value bytes */
int asn1_act_rec(void *ctx, int act, size_t hdrlen, unsigned char tag,
			const void *value, size_t vlen)
{
	(void)ctx;
	mix((uint64_t)act);
	mix((uint64_t)hdrlen);
	mix((uint64_t)tag);
	mix((uint64_t)vlen);
	const unsigned char *v = value;
	size_t n = vlen < 32 ? vlen : 32;
	for (size_t i = 0; i < n; i++) mix(v[i]);
	return 0;
}



static const struct asn1_decoder *const machines[] = {
	&d_seq, &d_seqof, &d_jump, &d_act_tiny, &d_cond, &d_indef, &d_setof,
	&d_overrun, &d_jumpover, &d_consunder, &d_jumpunder, &d_reserved,
	&mscode_decoder, &pkcs7_decoder, &pkcs8_decoder, &x509_akid_decoder, &x509_decoder,
};
#define NMACH ((int)(sizeof(machines)/sizeof(machines[0])))

static unsigned char data[70000];

static void put_tlv(unsigned char *b, int *o, unsigned char tag, const unsigned char *v, int n) {
	b[(*o)++] = tag;
	b[(*o)++] = (unsigned char)n;
	memcpy(b + *o, v, n);
	*o += n;
}

/* sel: 0=directed valid blobs x all machines, 1=truncated/mutated blobs,
   2=random data x all machines, 3=EMSGSIZE + long-tag + fuzz;
   n=iterations; seed=prng; spare=unused */
int64_t wrap_asn1(int64_t sel, int64_t n, int64_t seed, int64_t spare) {
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1; mix((uint64_t)seed);
    int ncase = (int)(n < 0 ? -(n % 16) : n % 16);
    mix(sel); mix(ncase);
    for (int i = 0; i < ncase; i++) {
        switch (sel) {
        case 0: {
            /* valid DER blobs */
            static const unsigned char int5[] = {5}, int300[] = {0x01, 0x2c};
            static const unsigned char oid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d};
            int o = 0;
            unsigned char inner[64], blob[256];
            int io = 0;
            put_tlv(inner, &io, 0x02, int5, 1);
            put_tlv(inner, &io, 0x02, int300, 2);
            put_tlv(blob, &o, 0x30, inner, io);           /* SEQ{INT,INT} */
            int o0 = o;
            put_tlv(blob, &o, 0x02, int5, 1);             /* bare INT */
            int o1 = o;
            put_tlv(blob, &o, 0x30, oid, 6);              /* SEQ{OID} */
            int o2 = o;
            /* SEQ OF { INT, SEQ{INT} } */
            unsigned char seqof[64]; int so = 0;
            put_tlv(seqof, &so, 0x02, int5, 1);
            unsigned char nested[16]; int no = 0;
            put_tlv(nested, &no, 0x02, int300, 2);
            put_tlv(seqof, &so, 0x30, nested, no);
            unsigned char seqofb[80]; int oo = 0;
            put_tlv(seqofb, &oo, 0x30, seqof, so);
            int o3 = oo;
            /* indefinite SEQ { INT } EOC */
            unsigned char indef[32]; int io2 = 0;
            indef[io2++] = 0x30; indef[io2++] = 0x80;
            indef[io2++] = 0x02; indef[io2++] = 0x01; indef[io2++] = 5;
            indef[io2++] = 0x00; indef[io2++] = 0x00;
            int o4 = io2;
            /* long-form length SEQ{INT} */
            unsigned char longf[32]; int lo = 0;
            longf[lo++] = 0x30; longf[lo++] = 0x81; longf[lo++] = 3;
            longf[lo++] = 0x02; longf[lo++] = 0x01; longf[lo++] = 7;
            int o5 = lo;
            for (int m = 0; m < NMACH; m++) {
                mix(asn1_ber_decoder(machines[m], 0, blob, o0));
                mix(asn1_ber_decoder(machines[m], 0, blob + o0, o1 - o0));
                mix(asn1_ber_decoder(machines[m], 0, blob + o1, o2 - o1));
                mix(asn1_ber_decoder(machines[m], 0, seqofb, o3));
                mix(asn1_ber_decoder(machines[m], 0, indef, o4));
                mix(asn1_ber_decoder(machines[m], 0, longf, o5));
            }
            break; }
        case 1: { /* truncations and single-byte mutations of valid blobs */
            unsigned char inner[64], blob[256];
            int io = 0, o = 0;
            static const unsigned char int5[] = {5};
            put_tlv(inner, &io, 0x02, int5, 1);
            put_tlv(inner, &io, 0x02, int5, 1);
            put_tlv(blob, &o, 0x30, inner, io);
            for (int cut = 0; cut <= o; cut++)
                for (int m = 0; m < NMACH; m++)
                    mix(asn1_ber_decoder(machines[m], 0, blob, cut));
            for (int pos = 0; pos < o; pos++) {
                unsigned char mut[256];
                memcpy(mut, blob, o);
                mut[pos] ^= (unsigned char)(1 + xr() % 255);
                for (int m = 0; m < NMACH; m++)
                    mix(asn1_ber_decoder(machines[m], 0, mut, o));
            }
            break; }
        case 2: { /* random data x all machines */
            for (int k = 0; k < 24; k++) {
                int dl = 1 + xr() % 64;
                for (int j = 0; j < dl; j++)
                    data[j] = (unsigned char)xr();
                for (int m = 0; m < NMACH; m++)
                    mix(asn1_ber_decoder(machines[m], 0, data, dl));
            }
            break; }
        default: { /* EMSGSIZE, long tag, fuzz machines */
            memset(data, 0, 65536);
            mix(asn1_ber_decoder(&d_seq, 0, data, 65536));
            mix(asn1_ber_decoder(&d_seq, 0, data, 65535));
            unsigned char longtag[16] = {0x1f, 0x81, 0x02, 0x01, 5};
            for (int m = 0; m < NMACH; m++)
                mix(asn1_ber_decoder(machines[m], 0, longtag, 5));
            for (int k = 0; k < 12; k++) {
                int dl = 1 + xr() % 40;
                for (int j = 0; j < dl; j++)
                    data[j] = (unsigned char)xr();
                int mi = (int)(xr() % NMACH);
                mix(asn1_ber_decoder(machines[mi], 0, data, dl));
            }
            break; }
        }
    }
    return (int64_t)D;
}
