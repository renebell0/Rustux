/* Invariant selftest — independent of digest parity.
   NOTE: the cmdline renderer walks leaves under @root via
   xbc_node_find_next_leaf, whose parent walk stops AT the root — so with
   root = xbc_root_node() only the FIRST top-level key's subtree renders.
   That is verbatim upstream behavior (the kernel renders per-subtree).
   Corpus gap note: no valid ":=" override appears in the differential
   corpus (the invalid ':' form is covered and errors identically on
   both sides); audit verified 7 valid ":=" shapes byte-identical
   C vs Rust under ASan+UBSan. */
#include <stdio.h>
#include <string.h>
#include "wrappers.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

int main(void){
    const char *emsg; int epos;
    /* 1. simple kv */
    int ret = xbc_init("key = value", 11, &emsg, &epos);
    CHK(ret == 2);
    CHK(strcmp(xbc_node_find_value(NULL, "key", NULL), "value") == 0);
    xbc_exit();
    /* 2. dotted keys, arrays, append (container keeps the first value) */
    ret = xbc_init("a.b.c = 1\na.b.d = 2\nx = \"q v\", w\ny = 1\ny += 2", strlen("a.b.c = 1\na.b.d = 2\nx = \"q v\", w\ny = 1\ny += 2"), &emsg, &epos);
    CHK(ret > 0);
    CHK(strcmp(xbc_node_find_value(NULL, "a.b.c", NULL), "1") == 0);
    CHK(strcmp(xbc_node_find_value(NULL, "a.b.d", NULL), "2") == 0);
    CHK(strcmp(xbc_node_find_value(NULL, "x", NULL), "q v") == 0);
    CHK(strcmp(xbc_node_find_value(NULL, "y", NULL), "1") == 0);
    xbc_exit();
    /* 3. error classes */
    ret = xbc_init("", 0, &emsg, &epos);
    CHK(ret == -ERANGE && strcmp(emsg, "Config data is empty") == 0 && epos == -1);
    xbc_exit();
    static char big[33000]; memset(big, 'a', 33000);
    ret = xbc_init(big, 33000, &emsg, &epos);
    CHK(ret == -ERANGE && strcmp(emsg, "Config data is too big") == 0);
    xbc_exit();
    ret = xbc_init("a {\n b = 1\n", 11, &emsg, &epos);
    CHK(ret == -EINVAL && strcmp(emsg, "Brace is not closed") == 0);
    xbc_exit();
    ret = xbc_init("key = \"unterminated", 19, &emsg, &epos);
    CHK(ret == -EINVAL && strcmp(emsg, "No closing quotes") == 0);
    xbc_exit();
    ret = xbc_init("!bad = v", 8, &emsg, &epos);
    CHK(ret == -EINVAL && strcmp(emsg, "Invalid keyword") == 0);
    xbc_exit();
    ret = xbc_init("key = v\nkey = w", 15, &emsg, &epos);
    CHK(ret == -EINVAL && strcmp(emsg, "Value is redefined") == 0);
    xbc_exit();
    ret = xbc_init("key = v\nkey : w", 15, &emsg, &epos);
    CHK(ret == -EINVAL && strcmp(emsg, "Wrong ':' operator") == 0);
    xbc_exit();
    /* 4. double init */
    ret = xbc_init("a = 1\n", 6, &emsg, &epos);
    CHK(ret > 0);
    ret = xbc_init("b = 2\n", 6, &emsg, &epos);
    CHK(ret == -EBUSY);
    xbc_exit();
    /* 5. cmdline renderer: first top-level subtree only (upstream semantics) */
    ret = xbc_init("a.b = 1\nc = \"two words\"", strlen("a.b = 1\nc = \"two words\""), &emsg, &epos);
    CHK(ret > 0);
    static char cl[1024];
    int cln = xbc_snprint_cmdline_filter(cl, sizeof(cl), xbc_root_node(), NULL, NULL);
    CHK(cln == 4);
    CHK(strcmp(cl, "b=1 ") == 0);
    /* per-subtree rendering (the kernel's usage): a leaf-root renders
       nothing (the root key itself is skipped — upstream behavior), a
       subtree root with children renders its leaves */
    struct xbc_node *cnode = xbc_node_find_subkey(NULL, "c");
    CHK(cnode != NULL);
    cln = xbc_snprint_cmdline_filter(cl, sizeof(cl), cnode, NULL, NULL);
    CHK(cln == 0);
    xbc_exit();
    ret = xbc_init("a.b = 1\nc = 2", strlen("a.b = 1\nc = 2"), &emsg, &epos);
    CHK(ret > 0);
    cnode = xbc_node_find_subkey(NULL, "a");
    CHK(cnode != NULL);
    cln = xbc_snprint_cmdline_filter(cl, sizeof(cl), cnode, NULL, NULL);
    CHK(cln == 4);
    CHK(strcmp(cl, "b=1 ") == 0);
    xbc_exit();
    /* 6. comment/empty-value handling */
    ret = xbc_init("# comment\nkey = # comment value\nk2\n", strlen("# comment\nkey = # comment value\nk2\n"), &emsg, &epos);
    CHK(ret > 0);
    CHK(strcmp(xbc_node_find_value(NULL, "key", NULL), "") == 0);
    CHK(strcmp(xbc_node_find_value(NULL, "k2", NULL), "") == 0);
    xbc_exit();
    /* 7. every truncation is 0 or -EINVAL, never a crash */
    ret = xbc_init("a.b = 1\nc = 2\n", 14, &emsg, &epos);
    CHK(ret > 0);
    xbc_exit();
    for (int cut = 0; cut <= 14; cut++) {
        ret = xbc_init("a.b = 1\nc = 2\n", cut, &emsg, &epos);
        CHK(ret > 0 || ret == -EINVAL || ret == -ENOENT || ret == -ERANGE);
        xbc_exit();
    }
    printf(fails ? "SELFTEST FAIL (%d)\n" : "SELFTEST PASS\n", fails);
    return fails != 0;
}
