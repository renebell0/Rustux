/* Invariant selftest — independent of digest parity */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include "glob_core.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)
#define EQ(p,s,w) do{ bool g = glob_match(p,s); if(g != (w)){ printf("FAIL [%s] vs [%s]: got %d want %d\n", p, s, g, (w)); fails++; } }while(0)

int main(void){
    /* 1. empty pattern / empty string */
    EQ("", "", true);
    EQ("", "a", false);
    /* 2. * matches everything, including empty and / */
    EQ("*", "", true);
    EQ("*", "a", true);
    EQ("*", "a/b/c", true);
    EQ("*", "aaaaaaaaaa", true);
    /* 3. ? : anything but nul, exactly one */
    EQ("?", "", false);
    EQ("?", "a", true);
    EQ("?", "ab", false);
    EQ("a?c", "abc", true);
    EQ("a?c", "ac", false);
    EQ("a?c", "abbc", false);
    /* 4. * zero-length and multi */
    EQ("a*bc", "abc", true);
    EQ("a*bc", "axxbc", true);
    EQ("a*bc", "abcx", false);
    EQ("*abc", "abc", true);
    EQ("*abc", "xabc", true);
    EQ("*abc", "abcx", false);
    EQ("abc*", "abc", true);
    EQ("abc*", "abcx", true);
    EQ("a*b*c*", "aXbYc", true);
    EQ("a*b*c*", "acb", false);
    /* 5. classes */
    EQ("[abc]", "a", true);
    EQ("[abc]", "d", false);
    EQ("[!abc]", "d", true);
    EQ("[!abc]", "a", false);
    EQ("[a-z]", "m", true);
    EQ("[a-z]", "M", false);
    EQ("[!a-z]", "M", true);
    EQ("[]]", "]", true);       /* first span may begin with ']' */
    EQ("[]]", "[", false);
    EQ("[-a]", "-", true);      /* '-' first is literal */
    EQ("[-a]", "a", true);
    EQ("[a-]", "-", true);      /* '-' last is literal */
    EQ("[a-]", "a", true);
    EQ("[a-c-e]", "b", true);   /* spans a-c and '-'..'e' */
    EQ("[a-c-e]", "d", false);  /* second span is literal '-', third 'e' */
    EQ("[a-c-e]", "f", false);
    EQ("[z-a]", "z", false);    /* reversed range matches nothing */
    EQ("[abc]", "", false);     /* class vs nul */
    /* 6. escapes */
    EQ("\\*", "*", true);
    EQ("\\*", "x", false);
    EQ("\\\\", "\\", true);
    EQ("\\[", "[", true);
    EQ("?\\?", "x?", true);
    EQ("*\\", "anything", true);  /* escaped nul at end matches exhaustion */
    EQ("*\\", "", true);
    /* 7. unterminated [ matches literally */
    EQ("[", "[", true);
    EQ("[", "x", false);
    EQ("[abc", "[", false);     /* malformed class matches '[' then continues literally */
    EQ("[abc", "[abc", true);
    EQ("[abc", "a", false);
    EQ("[a-", "-", false);      /* malformed range: '[' literal vs '-' -> backtrack false */
    EQ("[a-", "[", false);       /* ...but matches a literal '[' */
    /* 8. multiple stars */
    EQ("**", "x", true);
    EQ("*?*", "", false);
    EQ("*?*", "a", true);
    EQ("*a*", "ba", true);
    /* 9. quadratic worst case */
    EQ("*aaaaa", "aaaaaaaaaa", true);
    EQ("*aaaaab", "aaaaaaaaaa", false);
    /* 10. match_len: bounds and embedded NUL */
    CHK(glob_match_len("abc", "abcX", 3) == true);
    CHK(glob_match_len("abcX", "abcX", 3) == false);
    CHK(glob_match_len("abc", "abc", 2) == false);
    CHK(glob_match_len("abc", "abc", 3) == true);
    { char s[] = {'a','b',0,'c'}; CHK(glob_match_len("ab", s, 4) == true); }
    { char s[] = {'a','b',0,'c'}; CHK(glob_match_len("abc", s, 4) == false); }
    /* 10b. audit regressions: malformed class is never a wildcard */
    EQ("[", "X", false);
    EQ("[", "[", true);
    EQ("*[", "anything", false);
    EQ("*[a", "aa", false);
    EQ("ab[", "abX", false);
    EQ("ab[", "ab[", true);
    /* 11. leading-dot and slash are NOT special */
    EQ("*.c", "x.y.c", true);
    EQ("*", ".hidden", true);
    printf(fails ? "SELFTEST FAIL (%d)\n" : "SELFTEST PASS\n", fails);
    return fails != 0;
}
