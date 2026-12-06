#!/bin/sh
set -e
LINUX_REF=${LINUX_REF:-$HOME/linux-ref}
fails=0
check() {
    file=$1; needle=$2; label=$3
    if ! grep -qF -- "$needle" "$LINUX_REF/$file" 2>/dev/null; then
        echo "DRIFT: $label ($file)"
        fails=$((fails + 1))
    fi
}
check lib/bch.c 'static u8 swap_bits(struct bch_control *bch, u8 in)' 'swap_bits helper'
check lib/bch.c 'p = bch->mod8_tab + (l+1)*(((ecc[0] >> 24)^(tmp)) & 0xff);' 'unaligned encode table index'
check lib/bch.c 'static inline int modulo(struct bch_control *bch, unsigned int v)' 'modulo helper'
check lib/bch.c 'return (a && b) ? bch->a_pow_tab[mod_s(bch, bch->a_log_tab[a]+' 'gf_mul'
check lib/bch.c 'ecc[s/32] &= ~((1u << (32-m))-1);' 'syndrome extra-bits mask'
check lib/bch.c 'syn[2*j+1] = gf_sqr(bch, syn[j]);' 'even syndrome squaring'
check lib/bch.c '/* use simplified binary Berlekamp-Massey algorithm */' 'Berlekamp-Massey'
check lib/bch.c 'return (elp->deg > t) ? -1 : (int)elp->deg;' 'elp degree check'
check lib/bch.c 'static int solve_linear_system(struct bch_control *bch, unsigned int *rows,' 'linear solver'
check lib/bch.c 'for (j = 8; j != 0; j >>= 1, mask ^= (mask << j)) {' 'transpose post-ordering'
check lib/bch.c 'static int find_affine4_roots(struct bch_control *bch, unsigned int a,' 'affine4 roots'
check lib/bch.c 'r ^= bch->xi_tab[i];' 'deg2 xi table'
check lib/bch.c 'static void gf_poly_mod(struct bch_control *bch, struct gf_poly *a,' 'poly mod'
check lib/bch.c 'static struct gf_poly *gf_poly_gcd(struct bch_control *bch, struct gf_poly *a,' 'poly gcd'
check lib/bch.c 'static void factor_polynomial(struct bch_control *bch, int k, struct gf_poly *f,' 'BTA factor'
check lib/bch.c 'static int find_poly_roots(struct bch_control *bch, unsigned int k,' 'BTZ roots'
check lib/bch.c 'if (8*len > (bch->n-bch->ecc_bits))' 'decode len check'
check lib/bch.c 'errloc[i] = nbits-1-errloc[i];' 'errloc postprocess'
check lib/bch.c 'static int build_gf_tables(struct bch_control *bch, unsigned int poly)' 'gf tables'
check lib/bch.c '/* polynomial is not primitive (a^i=1 with 0<i<2^m-1) */' 'primitivity check'
check lib/bch.c 'static uint32_t *compute_generator_polynomial(struct bch_control *bch)' 'generator poly'
check lib/bch.c '0x25, 0x43, 0x83, 0x11d, 0x211, 0x409, 0x805, 0x1053, 0x201b,' 'default prim polys'
check include/linux/bch.h 'struct gf_poly *poly_2t[4];' 'poly_2t scratch'
check include/linux/bch.h 'bool		swap_bits;' 'swap_bits field'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
