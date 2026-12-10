//! newc ("070701"/"070702") cpio archive reader — the initrd format.
//!
//! The archive is hostile input: every header field is hex-validated,
//! every extent is checked arithmetic, and the filename MUST be
//! NUL-terminated at namesize-1 — verified, never assumed. That check
//! is the exact shape of the CVE-2024-53142 fix (Linux's initramfs
//! trusted the terminator and could read past the name).
//!
//! Scope: read-only lookup of regular files by name. No extraction,
//! no filesystem writes — this feeds bytes to the ELF loader.
//!
//! Two walk disciplines (run-571): the forgiving iterators
//! (`entries`/`find`/`meta`) keep their historical first-wins,
//! stop-at-first-defect behavior — every existing caller depends on
//! it — while `validate()` is the strict boot-time gate: it walks
//! the whole archive and reports the FIRST defect with its offset
//! instead of silently truncating the walk. A truncated archive
//! used to boot with fewer tasks and no error at all; now the boot
//! log names the defect. `validate()` also verifies the per-file
//! CRC of "070702" entries (the check field, zlib CRC-32 over the
//! file data) — upstream Linux parses but does not verify it, so a
//! corrupt 070702 member used to reach the ELF loader unchecked.
//! Duplicate names are NOT a validate() error by design: the
//! builder (tools/mkinitrd.py) rejects them fail-closed, and the
//! reader keeps upstream first-wins lookup semantics; the boot
//! spawn loop queues every entry, duplicates included, exactly as
//! before — changing that would change which tasks boot.

/// Header: 6 magic + 13 fields of 8 ASCII-hex digits each.
const HDR_LEN: usize = 110;
/// Field offsets inside the 110-byte header.
const MODE_OFF: usize = 14;
const UID_OFF: usize = 22;
const GID_OFF: usize = 30;
const FILESIZE_OFF: usize = 54;
const NAMESIZE_OFF: usize = 94;
/// c_check — the per-file CRC, meaningful only for "070702".
const CHECK_OFF: usize = 102;
/// Saner-than-need bounds against malformed archives (raised 256 -> 4096
/// so growing multi-hundred-entry initrds never truncate silently).
const MAX_ENTRIES: usize = 4096;
const MAX_NAME: usize = 4096;

fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|x| x & !3)
}

/// Parse an 8-digit ASCII-hex field. Any non-hex byte rejects the
/// whole archive — no partial-parse tolerance.
fn hex8(b: &[u8]) -> Option<u64> {
    if b.len() < 8 {
        return None;
    }
    let mut v = 0u64;
    for &c in &b[..8] {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | d as u64;
    }
    Some(v)
}

/// One validated entry: name (NUL stripped) and data.
struct Entry<'a> {
    name: &'a [u8],
    data: &'a [u8],
    /// c_mode from the header — the recorded file type+perm bits.
    mode: u32,
    /// c_uid / c_gid — the recorded owner. mkinitrd writes 0/0
    /// (everything is root-owned), but the DAC layer honors whatever
    /// the archive says.
    uid: u32,
    gid: u32,
    /// Archive offset of the next header.
    next: usize,
    /// True for the TRAILER!!! record — ends the archive.
    trailer: bool,
}

/// Why a strict walk (`validate`) rejected an archive. The offset
/// is the byte offset of the offending entry's header, so the boot
/// log points at the corruption instead of just saying "invalid".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioError {
    /// Header, name, or data runs past the end of the image.
    Truncated(usize),
    /// Magic is neither "070701" nor "070702".
    BadMagic(usize),
    /// A header field is not 8 ASCII-hex digits.
    BadHex(usize),
    /// namesize is 0 or over MAX_NAME.
    BadNamesize(usize),
    /// The name's last byte (at namesize-1) is not NUL — the
    /// CVE-2024-53142 shape.
    MissingNul(usize),
    /// NUL inside the name before the terminator.
    InteriorNul(usize),
    /// A ".." path segment (traversal out of the archive root).
    DotDot(usize),
    /// Empty name (namesize == 1, just the terminator).
    EmptyName(usize),
    /// Name starts with '/' — archive members are relative.
    AbsoluteName(usize),
    /// "070702" entry whose check field != CRC-32 of its data.
    BadCheck(usize),
    /// The walk ended (clean end of image) with no TRAILER!!!.
    MissingTrailer,
    /// More than MAX_ENTRIES entries before the trailer.
    TooManyEntries,
}

/// Parse the entry starting at `off`. Returns the first defect
/// found, with its offset — never a silent skip.
fn entry_at<'a>(img: &'a [u8], off: usize) -> Result<Entry<'a>, CpioError> {
    let hdr = img
        .get(off..off.checked_add(HDR_LEN).ok_or(CpioError::Truncated(off))?)
        .ok_or(CpioError::Truncated(off))?;
    let magic_070702 = if hdr[0..6] == *b"070702" {
        true
    } else if hdr[0..6] == *b"070701" {
        false
    } else {
        return Err(CpioError::BadMagic(off));
    };
    let field = |o: usize| hex8(&hdr[o..o + 8]).ok_or(CpioError::BadHex(off));
    let mode = field(MODE_OFF)? as u32;
    let uid = field(UID_OFF)? as u32;
    let gid = field(GID_OFF)? as u32;
    let filesize = field(FILESIZE_OFF)? as usize;
    let namesize = field(NAMESIZE_OFF)? as usize;
    if namesize == 0 || namesize > MAX_NAME {
        return Err(CpioError::BadNamesize(off));
    }
    let name_end = HDR_LEN
        .checked_add(namesize)
        .ok_or(CpioError::Truncated(off))?;
    let name = img
        .get(
            off.checked_add(HDR_LEN).ok_or(CpioError::Truncated(off))?
                ..off.checked_add(name_end).ok_or(CpioError::Truncated(off))?,
        )
        .ok_or(CpioError::Truncated(off))?;
    // The terminator is part of namesize and must be present —
    // the CVE-2024-53142 discipline, not a convention — and interior
    // NULs or `..` traversal segments are rejected as malformed.
    if name[namesize - 1] != 0 {
        return Err(CpioError::MissingNul(off));
    }
    let name = &name[..namesize - 1];
    if name.is_empty() {
        return Err(CpioError::EmptyName(off));
    }
    if name[0] == b'/' {
        return Err(CpioError::AbsoluteName(off));
    }
    let trailer = name == b"TRAILER!!!";
    if name.contains(&0) {
        return Err(CpioError::InteriorNul(off));
    }
    if !trailer && name.split(|&c| c == b'/').any(|seg| seg == b"..") {
        return Err(CpioError::DotDot(off));
    }
    let data_off = off
        .checked_add(align4(name_end).ok_or(CpioError::Truncated(off))?)
        .ok_or(CpioError::Truncated(off))?;
    let data = img
        .get(
            data_off
                ..data_off
                    .checked_add(filesize)
                    .ok_or(CpioError::Truncated(off))?,
        )
        .ok_or(CpioError::Truncated(off))?;
    // "070702" carries a per-file CRC in the check field (zlib
    // CRC-32 over the file data, same convention as the manifest).
    // "070701" writes 0 there and is unchecked, as before.
    if magic_070702 {
        let check = field(CHECK_OFF)? as u32;
        if !klib::crc::crc32_le(!0, data) != check {
            return Err(CpioError::BadCheck(off));
        }
    }
    Ok(Entry {
        name,
        data,
        mode,
        uid,
        gid,
        next: data_off
            .checked_add(align4(filesize).ok_or(CpioError::Truncated(off))?)
            .ok_or(CpioError::Truncated(off))?,
        trailer,
    })
}

/// Strict boot-time gate: walk the whole archive and return the
/// entry count (excluding TRAILER!!!) or the first defect with its
/// offset. A missing trailer, a truncated tail, or an over-long
/// archive are defects too — the forgiving iterators below used to
/// swallow all three silently, which is how a dropped firmware
/// sector could boot fewer tasks with no error anywhere.
pub fn validate(img: &[u8]) -> Result<usize, CpioError> {
    let mut off = 0usize;
    let mut count = 0usize;
    loop {
        if off >= img.len() {
            return Err(CpioError::MissingTrailer);
        }
        let e = entry_at(img, off)?;
        off = e.next;
        if e.trailer {
            return Ok(count);
        }
        count += 1;
        if count > MAX_ENTRIES {
            return Err(CpioError::TooManyEntries);
        }
    }
}

/// Iterate (name, data) over every well-formed entry until TRAILER!!!,
/// a malformed entry, or the hard entry bound — whichever comes first.
/// Forgiving by design (see the module docs): use `validate()` when
/// the caller needs to know the archive was well-formed.
pub fn entries(img: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
    let mut off = 0usize;
    let mut steps = 0usize;
    core::iter::from_fn(move || {
        if steps == MAX_ENTRIES {
            return None;
        }
        steps += 1;
        let e = entry_at(img, off).ok()?;
        off = e.next;
        if e.trailer {
            return None;
        }
        Some((e.name, e.data))
    })
}

/// Same walk as `entries` but yields the c_mode too — stat, access,
/// and the exec permission check all honor recorded perm bits.
pub fn entries_m(
    img: &[u8],
) -> impl Iterator<Item = (&[u8], &[u8], u32)> + '_ {
    let mut off = 0usize;
    let mut steps = 0usize;
    core::iter::from_fn(move || {
        if steps == MAX_ENTRIES {
            return None;
        }
        steps += 1;
        let e = entry_at(img, off).ok()?;
        off = e.next;
        if e.trailer {
            return None;
        }
        Some((e.name, e.data, e.mode))
    })
}

/// Single-name owner/mode resolution for the DAC layer — one walk
/// of the archive, (mode, uid, gid) of the exact member or None.
/// Cheaper than entries_m().find() only in clarity; the archive is
/// small and open already walks it twice.
pub fn meta(img: &[u8], want: &[u8]) -> Option<(u32, u32, u32)> {
    let mut off = 0usize;
    let mut steps = 0usize;
    loop {
        if steps == MAX_ENTRIES {
            return None;
        }
        steps += 1;
        let e = entry_at(img, off).ok()?;
        if e.trailer {
            return None;
        }
        if e.name == want {
            return Some((e.mode, e.uid, e.gid));
        }
        off = e.next;
    }
}

/// Look up `want` (exact filename, no leading /) and return its data
/// bytes. Returns None on any malformed entry or a missing file.
pub fn find<'a>(img: &'a [u8], want: &[u8]) -> Option<&'a [u8]> {
    entries(img).find(|(n, _)| *n == want).map(|(_, d)| d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pad4(v: &mut Vec<u8>) {
        while v.len() % 4 != 0 {
            v.push(0);
        }
    }

    fn hdr(filesize: usize, namesize: usize) -> Vec<u8> {
        let fields: [usize; 11] = [1, 0o100644, 0, 0, 1, 0, filesize, 0, 1, 0, 0];
        let mut h = b"070701".to_vec();
        for f in fields {
            h.extend_from_slice(format!("{:08x}", f).as_bytes());
        }
        h.extend_from_slice(format!("{:08x}", namesize).as_bytes());
        h.extend_from_slice(b"00000000"); // check
        h
    }

    fn arc(entries: &[(&[u8], &[u8])], trailer: bool) -> Vec<u8> {
        let mut v = Vec::new();
        for (name, data) in entries {
            v.extend(hdr(data.len(), name.len() + 1));
            v.extend_from_slice(name);
            v.push(0);
            pad4(&mut v);
            v.extend_from_slice(data);
            pad4(&mut v);
        }
        if trailer {
            v.extend(hdr(0, 11));
            v.extend_from_slice(b"TRAILER!!!\0");
            pad4(&mut v);
        }
        v
    }

    #[test]
    fn finds_file() {
        let a = arc(&[(b"init", b"ELF"), (b"other", b"xx")], true);
        assert_eq!(find(&a, b"init"), Some(&b"ELF"[..]));
        assert_eq!(find(&a, b"other"), Some(&b"xx"[..]));
        assert_eq!(find(&a, b"nope"), None);
    }

    #[test]
    fn empty_and_tiny() {
        assert_eq!(find(&[], b"init"), None);
        assert_eq!(find(b"070701", b"init"), None);
    }

    #[test]
    fn bad_magic() {
        let mut a = arc(&[(b"init", b"d")], true);
        a[5] = b'9';
        assert_eq!(find(&a, b"init"), None);
        // 070702 is accepted — but only with a correct check field:
        // the CRC gate (run-571) rejects a 070702 member whose check
        // does not match its data, so patch the CRC in too.
        a[5] = b'2';
        let c = crc32(b"d");
        a[102..110].copy_from_slice(format!("{:08x}", c).as_bytes());
        assert_eq!(find(&a, b"init"), Some(&b"d"[..]));
    }

    #[test]
    fn zero_namesize() {
        let mut a = arc(&[(b"init", b"d")], true);
        a[94..102].copy_from_slice(b"00000000");
        assert_eq!(find(&a, b"init"), None);
    }

    #[test]
    fn missing_name_nul() {
        // CVE-2024-53142: namesize claims 5 but last byte is not NUL.
        let mut a = Vec::new();
        a.extend(hdr(1, 5));
        a.extend_from_slice(b"init!"); // no terminator
        pad4(&mut a);
        a.push(b'd');
        pad4(&mut a);
        assert_eq!(find(&a, b"init"), None);
    }

    #[test]
    fn namesize_past_end() {
        let mut a = Vec::new();
        a.extend(hdr(1, 0xffff_ffff));
        assert_eq!(find(&a, b"init"), None);
        a.extend_from_slice(b"init\0");
        pad4(&mut a);
        assert_eq!(find(&a, b"init"), None);
    }

    #[test]
    fn filesize_past_end() {
        let mut a = Vec::new();
        a.extend(hdr(0x1000, 5));
        a.extend_from_slice(b"init\0");
        pad4(&mut a);
        a.extend_from_slice(b"d"); // only 1 byte, claims 0x1000
        assert_eq!(find(&a, b"init"), None);
    }

    #[test]
    fn file_after_trailer_never_seen() {
        let mut a = arc(&[(b"init", b"d")], true);
        let extra = arc(&[(b"init", b"SHADOW")], false);
        a.extend(extra);
        assert_eq!(find(&a, b"init"), Some(&b"d"[..]));
    }

    #[test]
    fn truncations() {
        let a = arc(&[(b"init", b"d")], false);
        // Half a header: reject.
        assert_eq!(find(&a[..a.len() / 2], b"init"), None);
        // Cutting the trailing pad is fine — the file data is intact.
        assert_eq!(find(&a[..a.len() - 3], b"init"), Some(&b"d"[..]));
        // Cutting into the file data: reject.
        assert_eq!(find(&a[..a.len() - 4], b"init"), None);
    }

    #[test]
    fn non_hex_field() {
        let mut a = arc(&[(b"init", b"d")], true);
        a[56] = b'z'; // filesize digits
        assert_eq!(find(&a, b"init"), None);
    }

    #[test]
    fn rejects_embedded_nul_and_dotdot() {
        let a1 = arc(&[(b"init\0shadow", b"d")], true);
        assert_eq!(find(&a1, b"init\0shadow"), None);
        let a2 = arc(&[(b"usr/../etc/shadow", b"d")], true);
        assert_eq!(find(&a2, b"usr/../etc/shadow"), None);
    }

    // --- run-571 validate() tests ---

    fn crc32(data: &[u8]) -> u32 {
        !klib::crc::crc32_le(!0, data)
    }

    fn hdr_checked(magic: &[u8; 6], filesize: usize, namesize: usize, check: u32) -> Vec<u8> {
        let fields: [usize; 11] = [1, 0o100644, 0, 0, 1, 0, filesize, 0, 1, 0, 0];
        let mut h = magic.to_vec();
        for f in fields {
            h.extend_from_slice(format!("{:08x}", f).as_bytes());
        }
        h.extend_from_slice(format!("{:08x}", namesize).as_bytes());
        h.extend_from_slice(format!("{:08x}", check).as_bytes());
        h
    }

    fn arc_checked(entries: &[(&[u8], &[u8])], trailer: bool) -> Vec<u8> {
        // Every entry is "070702" with a correct per-file CRC.
        let mut v = Vec::new();
        for (name, data) in entries {
            v.extend(hdr_checked(
                b"070702",
                data.len(),
                name.len() + 1,
                crc32(data),
            ));
            v.extend_from_slice(name);
            v.push(0);
            pad4(&mut v);
            v.extend_from_slice(data);
            pad4(&mut v);
        }
        if trailer {
            v.extend(hdr_checked(b"070702", 0, 11, crc32(b"")));
            v.extend_from_slice(b"TRAILER!!!\0");
            pad4(&mut v);
        }
        v
    }

    #[test]
    fn validate_ok_counts_entries() {
        let a = arc(&[(b"init", b"ELF"), (b"other", b"xx")], true);
        assert_eq!(validate(&a), Ok(2));
        assert_eq!(validate(&arc(&[], true)), Ok(0));
    }

    #[test]
    fn validate_missing_trailer() {
        let a = arc(&[(b"init", b"d")], false);
        assert_eq!(validate(&a), Err(CpioError::MissingTrailer));
        assert_eq!(validate(&[]), Err(CpioError::MissingTrailer));
        // A clean cut right after the last entry's data: still no
        // trailer, and the walk must say so, not silently accept.
        let mut b = arc(&[(b"init", b"d")], true);
        let cut = b.len() - 124; // drop the whole trailer entry
        b.truncate(cut);
        assert_eq!(validate(&b), Err(CpioError::MissingTrailer));
    }

    #[test]
    fn validate_names_the_defect() {
        // Bad magic at offset 0.
        let mut a = arc(&[(b"init", b"d")], true);
        a[0] = b'9';
        assert_eq!(validate(&a), Err(CpioError::BadMagic(0)));
        // Non-hex filesize digit.
        let mut b = arc(&[(b"init", b"d")], true);
        b[56] = b'z';
        assert_eq!(validate(&b), Err(CpioError::BadHex(0)));
        // Missing name NUL (CVE-2024-53142 shape).
        let mut c = Vec::new();
        c.extend(hdr(1, 5));
        c.extend_from_slice(b"init!");
        pad4(&mut c);
        c.push(b'd');
        pad4(&mut c);
        assert_eq!(validate(&c), Err(CpioError::MissingNul(0)));
        // filesize past the end.
        let mut d = Vec::new();
        d.extend(hdr(0x1000, 5));
        d.extend_from_slice(b"init\0");
        pad4(&mut d);
        d.extend_from_slice(b"d");
        assert_eq!(validate(&d), Err(CpioError::Truncated(0)));
        // Defect in the SECOND entry reports the second offset.
        // Entry 1 is 110 + align4(5) + align4(1) = 120 bytes.
        let mut e = arc(&[(b"init", b"d"), (b"other", b"xx")], true);
        e[120 + 56] = b'z'; // second header's filesize field
        assert_eq!(validate(&e), Err(CpioError::BadHex(120)));
    }

    #[test]
    fn validate_rejects_empty_and_absolute_names() {
        let mut a = Vec::new();
        a.extend(hdr(1, 1)); // namesize 1: just the NUL
        a.push(0);
        pad4(&mut a);
        a.push(b'd');
        pad4(&mut a);
        assert_eq!(validate(&a), Err(CpioError::EmptyName(0)));
        let b = arc(&[(b"/etc/passwd", b"d")], true);
        assert_eq!(validate(&b), Err(CpioError::AbsoluteName(0)));
    }

    #[test]
    fn validate_070702_crc() {
        let good = arc_checked(&[(b"init", b"ELF")], true);
        assert_eq!(validate(&good), Ok(1));
        assert_eq!(find(&good, b"init"), Some(&b"ELF"[..]));
        // Flip one data byte: the CRC no longer matches.
        let mut bad = good.clone();
        bad[116] ^= 0x01; // first data byte of "ELF"
        assert_eq!(validate(&bad), Err(CpioError::BadCheck(0)));
        // The forgiving walk treats a bad CRC as a defect like any
        // other: the corrupt member — and everything after it — is
        // invisible to find/entries. Only validate() names the
        // defect; the walk just stops.
        assert_eq!(find(&bad, b"init"), None);
        // A bad CRC in the SECOND entry still leaves the first one
        // visible, then stops the walk there.
        let two = arc_checked(&[(b"init", b"ELF"), (b"other", b"xx")], true);
        let mut two_bad = two.clone();
        two_bad[120 + 116] ^= 0x01;
        assert_eq!(validate(&two_bad), Err(CpioError::BadCheck(120)));
        assert_eq!(find(&two_bad, b"init"), Some(&b"ELF"[..]));
        assert_eq!(find(&two_bad, b"other"), None);
        // A 070701 entry's zero check field is never CRC-checked.
        let plain = arc(&[(b"init", b"ELF")], true);
        assert_eq!(validate(&plain), Ok(1));
    }

    #[test]
    fn validate_duplicate_is_ok_first_wins() {
        // Documented design decision (module docs): duplicates are
        // a builder-side rejection; the reader keeps first-wins.
        let a = arc(&[(b"init", b"first"), (b"init", b"second")], true);
        assert_eq!(validate(&a), Ok(2));
        assert_eq!(find(&a, b"init"), Some(&b"first"[..]));
    }

    #[test]
    fn validate_too_many_entries() {
        let mut v = Vec::new();
        for i in 0..=MAX_ENTRIES {
            let name = format!("f{}", i);
            v.extend(hdr(1, name.len() + 1));
            v.extend_from_slice(name.as_bytes());
            v.push(0);
            pad4(&mut v);
            v.push(b'd');
            pad4(&mut v);
        }
        v.extend(hdr(0, 11));
        v.extend_from_slice(b"TRAILER!!!\0");
        pad4(&mut v);
        assert_eq!(validate(&v), Err(CpioError::TooManyEntries));
    }

    #[test]
    fn validate_exactly_max_entries_ok() {
        // The bound is on ENTRIES, not records: 4096 entries plus
        // the trailer is legitimate and must validate.
        let mut v = Vec::new();
        for i in 0..MAX_ENTRIES {
            let name = format!("f{}", i);
            v.extend(hdr(1, name.len() + 1));
            v.extend_from_slice(name.as_bytes());
            v.push(0);
            pad4(&mut v);
            v.push(b'd');
            pad4(&mut v);
        }
        v.extend(hdr(0, 11));
        v.extend_from_slice(b"TRAILER!!!\0");
        pad4(&mut v);
        assert_eq!(validate(&v), Ok(MAX_ENTRIES));
    }
}
