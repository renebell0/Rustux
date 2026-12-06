//! lib/glob.c — shell-style glob matching, verbatim port.
//! Non-recursive backtracking matcher; `*` matches everything (no
//! special-casing of / or leading dot); classes are complemented by a
//! leading `!` (not `^`); an unterminated `[` matches literally.

/// Read the string byte at `pos`, honoring the optional length bound
/// (`str_end`): at or past the bound — and past the slice — reads as NUL.
fn str_byte(s: &[u8], pos: usize, str_end: Option<usize>) -> u8 {
    if let Some(e) = str_end {
        if pos >= e {
            return 0;
        }
    }
    s.get(pos).copied().unwrap_or(0)
}

/// Read the pattern byte at `pos`; past the slice reads as NUL. The
/// pattern is NUL-terminated; upstream never reads past its NUL+1.
fn pat_byte(p: &[u8], pos: usize) -> u8 {
    p.get(pos).copied().unwrap_or(0)
}

fn glob_match_str(pat: &[u8], s: &[u8], str_end: Option<usize>) -> bool {
    let mut pat_i = 0usize;
    let mut str_i = 0usize;
    let mut back_pat: Option<usize> = None;
    let mut back_str: usize = 0;

    loop {
        let c = str_byte(s, str_i, str_end);
        let mut d = pat_byte(pat, pat_i);
        pat_i += 1;
        str_i += 1;

        // `goto literal` from the class or escape cases re-enters the
        // shared literal check below with the (possibly updated) `d`.
        let mut goto_literal = d != b'?' && d != b'*' && d != b'[';
        let mut do_backtrack = false;

        if d == b'?' {
            if c == 0 {
                return false;
            }
        } else if d == b'*' {
            if pat_byte(pat, pat_i) == 0 {
                return true; // trailing * optimization
            }
            back_pat = Some(pat_i);
            str_i -= 1; // allow zero-length match
            back_str = str_i;
        } else if d == b'[' {
            if c == 0 {
                return false;
            }
            let inverted = pat_byte(pat, pat_i) == b'!';
            let mut class = if inverted { pat_i + 1 } else { pat_i };
            let mut a = pat_byte(pat, class);
            class += 1;
            let mut matched = false;
            let mut malformed = false;
            loop {
                let mut b = a;
                if a == 0 {
                    malformed = true; // goto literal
                    break;
                }
                if pat_byte(pat, class) == b'-' && pat_byte(pat, class + 1) != b']' {
                    b = pat_byte(pat, class + 1);
                    if b == 0 {
                        malformed = true; // goto literal
                        break;
                    }
                    class += 2;
                }
                if a <= c && c <= b {
                    matched = true;
                }
                a = pat_byte(pat, class);
                class += 1;
                if a == b']' {
                    break;
                }
            }
            if malformed {
                // goto literal: keeps the switch discriminant AND falls
                // through to the literal comparison (upstream compares the
                // current string byte against '[')
                d = b'[';
                goto_literal = true;
            } else if matched == inverted {
                do_backtrack = true;
            } else {
                pat_i = class;
            }
        } else if d == b'\\' {
            d = pat_byte(pat, pat_i);
            pat_i += 1;
        }

        if !goto_literal && !do_backtrack {
            continue;
        }
        if !do_backtrack {
            // literal check
            if c == d {
                if d == 0 {
                    return true;
                }
                continue;
            }
        }
        // backtrack
        if c == 0 || back_pat.is_none() {
            return false;
        }
        pat_i = back_pat.unwrap();
        back_str += 1;
        str_i = back_str;
    }
}

/// glob_match: pattern must match the entire NUL-terminated string.
pub fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    glob_match_str(pat, s, None)
}

/// glob_match_len: match against a length-bounded (not necessarily
/// NUL-terminated) buffer; a NUL within the bound still terminates.
pub fn glob_match_len(pat: &[u8], s: &[u8], len: usize) -> bool {
    glob_match_str(pat, s, Some(len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(glob_match(b"", b""));
        assert!(!glob_match(b"", b"a"));
        assert!(glob_match(b"*", b""));
        assert!(glob_match(b"*", b"a/b/c"));
        assert!(!glob_match(b"?", b""));
        assert!(glob_match(b"?", b"a"));
        assert!(!glob_match(b"?", b"ab"));
        assert!(glob_match(b"a*bc", b"abc")); // zero-length *
        assert!(glob_match(b"a*bc", b"axxbc"));
        assert!(!glob_match(b"a*bc", b"abcx"));
    }

    #[test]
    fn classes() {
        assert!(glob_match(b"[abc]", b"a"));
        assert!(!glob_match(b"[abc]", b"d"));
        assert!(glob_match(b"[!abc]", b"d"));
        assert!(glob_match(b"[a-z]", b"m"));
        assert!(glob_match(b"[]]", b"]")); // first span may begin with ]
        assert!(glob_match(b"[-a]", b"-"));
        assert!(glob_match(b"[a-]", b"-"));
        assert!(glob_match(b"[a-]", b"a"));
        // [a-c-e]: spans a-c, literal '-', literal 'e' — 'd' does NOT match
        assert!(glob_match(b"[a-c-e]", b"b"));
        assert!(!glob_match(b"[a-c-e]", b"d"));
        assert!(glob_match(b"[a-c-e]", b"e"));
        assert!(!glob_match(b"[z-a]", b"z")); // reversed range matches nothing
        assert!(!glob_match(b"[abc]", b""));
    }

    #[test]
    fn escapes_and_malformed() {
        assert!(glob_match(b"\\*", b"*"));
        assert!(!glob_match(b"\\*", b"x"));
        assert!(glob_match(b"\\\\", b"\\"));
        assert!(glob_match(b"\\[", b"["));
        assert!(glob_match(b"*\\", b"anything")); // escaped nul matches exhaustion
        assert!(glob_match(b"*\\", b""));
        // malformed class: matches '[' literally, then continues literally
        assert!(!glob_match(b"[abc", b"["));
        assert!(glob_match(b"[abc", b"[abc"));
        assert!(!glob_match(b"[a-", b"-"));
        assert!(!glob_match(b"[a-", b"["));
        assert!(glob_match(b"[", b"["));
    }

    #[test]
    fn quadratic_worst_case() {
        assert!(glob_match(b"*aaaaa", b"aaaaaaaaaa"));
        assert!(!glob_match(b"*aaaaab", b"aaaaaaaaaa"));
    }

    #[test]
    fn match_len_bounds() {
        assert!(glob_match_len(b"abc", b"abcX", 3));
        assert!(!glob_match_len(b"abcX", b"abcX", 3));
        assert!(!glob_match_len(b"abc", b"abc", 2));
        assert!(glob_match_len(b"abc", b"abc", 3));
        let s = [b'a', b'b', 0, b'c'];
        assert!(glob_match_len(b"ab", &s, 4)); // embedded NUL terminates
        assert!(!glob_match_len(b"abc", &s, 4));
    }

    #[test]
    fn no_special_casing() {
        assert!(glob_match(b"*.c", b"x.y.c"));
        assert!(glob_match(b"*", b".hidden"));
    }
}

#[cfg(test)]
mod audit_regressions {
    use super::*;

    #[test]
    fn malformed_class_is_not_a_wildcard() {
        // audit finding: malformed [ must compare against '[' literally,
        // never act as an always-match wildcard
        assert!(!glob_match(b"[", b"X"));
        assert!(glob_match(b"[", b"["));
        assert!(!glob_match(b"*['", b"anything"));
        assert!(!glob_match(b"*[a", b"aa"));
        assert!(!glob_match(b"ab[", b"abX"));
        assert!(glob_match(b"ab[", b"ab["));
        assert!(glob_match(b"[abc", b"[abc"));
        assert!(!glob_match(b"[a-", b"["));
    }
}
