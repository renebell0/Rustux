/* Generated from linux-ref scripts/asn1_compiler output for the five
 * crypto/asymmetric_keys grammars. Machine arrays verbatim; action
 * tables replaced by per-index recorder stubs. ACT_ names prefixed
 * per grammar to avoid collisions. */
#include "include/linux/asn1_ber_bytecode.h"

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
