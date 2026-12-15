//! JBD2 — journaling para ext3 (transacciones, commit y recovery).
//!
//! Port del formato en disco de `fs/jbd2` + `include/linux/jbd2.h`:
//! superblock V2, bloques descriptor/commit/revoke, checksums crc32c
//! (v2/v3) y recovery en pasadas (scan → verify → revoke → replay).
//! Core puro, sin alloc y sin `unsafe`: todo índice va acotado y todo
//! fallo es `None`/`false` en vez de un panic.
//!
//! El diseño completo (record, costura con el rung 02, límites) está
//! en `docs/ext3-journal-design.md`. El journal vive en el inodo 8
//! del fs; este módulo no sabe de inodos: trabaja sobre [`JournalIo`]
//! (log por índice de journal, home por nº de bloque del fs) y el
//! adaptador a `ext2w::BlockIoMut` + `ext2::block_map` es trabajo de
//! integración posterior.
//!
//! Todo multi-byte en disco es big-endian (al revés que el resto de
//! ext2/3/4, que es little-endian).

use klib::crc::crc32c;

/// Magic de todos los headers del journal.
pub const MAGIC: u32 = 0xc03b_3998;

/// Tipos de bloque (`h_blocktype`).
pub const DESCRIPTOR_BLOCK: u32 = 1;
pub const COMMIT_BLOCK: u32 = 2;
pub const SUPERBLOCK_V1: u32 = 3;
pub const SUPERBLOCK_V2: u32 = 4;
pub const REVOKE_BLOCK: u32 = 5;

/// Flags de tag (`t_flags`). DELETED (4) no tiene constante: Linux
/// v7.4-rc3 no lo pone ni lo lee en `fs/jbd2/` (solo el `#define` en
/// `jbd2.h`); el replay trata cada tag igual, ver `count_tags`.
pub const FLAG_ESCAPE: u32 = 1;
pub const FLAG_SAME_UUID: u32 = 2;
pub const FLAG_LAST_TAG: u32 = 8;

/// Features incompat del superblock.
pub const INCOMPAT_REVOKE: u32 = 0x0001;
pub const INCOMPAT_64BIT: u32 = 0x0002;
pub const INCOMPAT_ASYNC_COMMIT: u32 = 0x0004;
pub const INCOMPAT_CSUM_V2: u32 = 0x0008;
pub const INCOMPAT_CSUM_V3: u32 = 0x0010;
pub const INCOMPAT_FAST_COMMIT: u32 = 0x0020;

/// Feature compat: checksum v1 (otro algoritmo, no implementado).
pub const COMPAT_CHECKSUM: u32 = 0x0001;

/// Bits incompat que este port entiende.
pub const INCOMPAT_OK: u32 =
    INCOMPAT_REVOKE | INCOMPAT_64BIT | INCOMPAT_ASYNC_COMMIT | INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3;

/// Tipo de checksum: crc32c (el único que v2/v3 aceptan).
pub const CRC32C_CHKSUM: u8 = 4;

/// Mayor bloque que se bufferiza (igual que `ext2::MAX_BLOCK`).
pub const MAX_BLOCK: usize = 4096;
/// Menor bloque aceptado.
pub const MIN_BLOCK: usize = 1024;
/// Tags en staging por descriptor (escritor) y revokes por transacción.
pub const MAX_STAGE_TAGS: usize = 32;
pub const MAX_STAGE_REVOKE: usize = 32;
/// Transacciones y revokes por pasada de recovery.
pub const MAX_SCAN_TXNS: usize = 64;
pub const MAX_REVOKE: usize = 128;
/// Pasadas máximas de recovery antes de rendirse (progreso garantizado).
pub const MAX_RECOVER_PASSES: u32 = 64;

/// Offset del checksum del superblock dentro de sus 1024 B.
const SB_CHECKSUM_OFF: usize = 252;

fn rd_be16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn rd_be32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_be64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn wr_be32(b: &mut [u8], off: usize, v: u32) {
    if let Some(s) = b.get_mut(off..off + 4) {
        s.copy_from_slice(&v.to_be_bytes());
    }
}

/// Semilla de todos los checksums: `crc32c(~0, uuid)`.
pub fn csum_seed(uuid: &[u8; 16]) -> u32 {
    crc32c(!0, uuid)
}

/// Header común de 12 B: magic, tipo, secuencia.
pub fn parse_header(buf: &[u8]) -> Option<(u32, u32)> {
    if buf.len() < 12 || rd_be32(buf, 0)? != MAGIC {
        return None;
    }
    Some((rd_be32(buf, 4)?, rd_be32(buf, 8)?))
}

/// Superblock del journal ya parseado (solo los campos que se usan).
#[derive(Clone, Copy)]
pub struct JournalSuperblock {
    pub version: u32,
    pub block_size: u32,
    pub maxlen: u32,
    pub first: u32,
    pub sequence: u32,
    pub start: u32,
    pub errno: i32,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: [u8; 16],
    pub nr_users: u32,
    pub dynsuper: u32,
    pub max_transaction: u32,
    pub max_trans_data: u32,
    pub checksum_type: u8,
    pub num_fc_blks: u32,
    pub checksum: u32,
}

impl JournalSuperblock {
    /// ¿Lleva checksums v2 o v3? (El layout de tag cambia solo con v3.)
    pub fn has_csum(&self) -> bool {
        self.feature_incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3) != 0
    }
    pub fn is_csum_v3(&self) -> bool {
        self.feature_incompat & INCOMPAT_CSUM_V3 != 0
    }
    pub fn is_64bit(&self) -> bool {
        self.feature_incompat & INCOMPAT_64BIT != 0
    }
    /// Bytes por tag, sin contar el UUID de 16 B que sigue a un tag
    /// sin SAME_UUID: v3 siempre 16; legacy 12 con 64BIT, 8 sin él.
    pub fn tag_bytes(&self) -> usize {
        if self.is_csum_v3() {
            16
        } else if self.is_64bit() {
            12
        } else {
            8
        }
    }
    /// Cola de checksum (4 B) al final de descriptor/revoke, o 0.
    pub fn tail_bytes(&self) -> usize {
        if self.has_csum() {
            4
        } else {
            0
        }
    }
    /// ¿Este journal se puede montar/escribir con este port? Rechaza
    /// FAST_COMMIT, bits incompat desconocidos, v2+v3 a la vez, la
    /// v1 (otro algoritmo), ro_compat desconocido y un
    /// `s_checksum_type` que no sea crc32c cuando hay v2/v3.
    pub fn supported(&self) -> bool {
        if self.feature_incompat & !INCOMPAT_OK != 0 {
            return false;
        }
        if self.feature_incompat & INCOMPAT_CSUM_V2 != 0
            && self.feature_incompat & INCOMPAT_CSUM_V3 != 0
        {
            return false;
        }
        if self.feature_compat & COMPAT_CHECKSUM != 0 {
            return false;
        }
        if self.feature_ro_compat != 0 {
            return false;
        }
        if self.has_csum() && self.checksum_type != CRC32C_CHKSUM {
            return false;
        }
        true
    }
    /// Log válido: [first, maxlen).
    pub fn log_len(&self) -> u32 {
        self.maxlen.saturating_sub(self.first)
    }
}

/// Parse del superblock desde el bloque 0 del journal (`buf` debe
/// tener al menos 1024 B; con v2/v3 se verifica el checksum del
/// superblock sobre sus 1024 B con el campo a cero).
pub fn parse_superblock(buf: &[u8]) -> Option<JournalSuperblock> {
    if buf.len() < 1024 {
        return None;
    }
    let (btype, _seq) = parse_header(buf)?;
    if btype != SUPERBLOCK_V1 && btype != SUPERBLOCK_V2 {
        return None;
    }
    let block_size = rd_be32(buf, 12)?;
    if block_size < MIN_BLOCK as u32
        || block_size > MAX_BLOCK as u32
        || !block_size.is_power_of_two()
        || block_size as usize > buf.len()
    {
        return None;
    }
    let maxlen = rd_be32(buf, 16)?;
    let first = rd_be32(buf, 20)?;
    // El mkfs mínimo de Linux es 1024 bloques, pero el loader no lo
    // impone: el mínimo aquí deja journals sintéticos pequeños para
    // tests (superblock + al menos una transacción completa).
    if maxlen < 8 || first == 0 || first >= maxlen {
        return None;
    }
    let start = rd_be32(buf, 28)?;
    if start >= maxlen {
        return None;
    }
    let (compat, incompat, ro_compat, mut uuid, nr_users, dynsuper, max_tx, max_data, ctype, nfc, csum);
    if btype == SUPERBLOCK_V2 {
        compat = rd_be32(buf, 36)?;
        incompat = rd_be32(buf, 40)?;
        ro_compat = rd_be32(buf, 44)?;
        uuid = [0u8; 16];
        uuid.copy_from_slice(buf.get(48..64)?);
        nr_users = rd_be32(buf, 64)?;
        dynsuper = rd_be32(buf, 68)?;
        max_tx = rd_be32(buf, 72)?;
        max_data = rd_be32(buf, 76)?;
        ctype = *buf.get(80)?;
        nfc = rd_be32(buf, 84)?;
        csum = rd_be32(buf, SB_CHECKSUM_OFF)?;
    } else {
        compat = 0;
        incompat = 0;
        ro_compat = 0;
        uuid = [0u8; 16];
        nr_users = 0;
        dynsuper = 0;
        max_tx = 0;
        max_data = 0;
        ctype = 0;
        nfc = 0;
        csum = 0;
    }
    let sb = JournalSuperblock {
        version: btype,
        block_size,
        maxlen,
        first,
        sequence: rd_be32(buf, 24)?,
        start,
        errno: rd_be32(buf, 32)? as i32,
        feature_compat: compat,
        feature_incompat: incompat,
        feature_ro_compat: ro_compat,
        uuid,
        nr_users,
        dynsuper,
        max_transaction: max_tx,
        max_trans_data: max_data,
        checksum_type: ctype,
        num_fc_blks: nfc,
        checksum: csum,
    };
    if !sb.supported() {
        return None;
    }
    if sb.has_csum() && !superblock_checksum_ok(buf, &sb) {
        return None;
    }
    Some(sb)
}

/// Verificación del checksum del superblock (v2/v3, crc32c sobre
/// sus 1024 B con el campo a cero). OJO: Linux siembra este checksum
/// con `~0`, NO con la semilla UUID (`jbd2_superblock_csum_set` /
/// `jbd2_superblock_csum_verify` en fs/jbd2/journal.c usan `~0`;
/// la semilla UUID es solo para los bloques de transacción).
/// Sembrarlo con la UUID pasaba el self-check interno pero e2fsck
/// 1.47.0 rechazaba el journal ("Journal superblock is corrupt",
/// verificado por bisección: solo `crc32c(~0, bloque)` lo acepta).
pub fn superblock_checksum_ok(buf: &[u8], sb: &JournalSuperblock) -> bool {
    if buf.len() < 1024 {
        return false;
    }
    let mut c = crc32c(!0, &buf[..SB_CHECKSUM_OFF]);
    c = crc32c(c, &[0u8; 4]);
    c = crc32c(c, &buf[SB_CHECKSUM_OFF + 4..1024]);
    c == sb.checksum
}

/// Serializa el superblock en `out` (al menos 1024 B; el resto se
/// pone a cero). Con v2/v3 calcula el checksum antes de escribirlo.
pub fn write_superblock(sb: &JournalSuperblock, out: &mut [u8]) {
    if out.len() < 1024 {
        return;
    }
    out[..1024].fill(0);
    wr_be32(out, 0, MAGIC);
    wr_be32(out, 4, sb.version);
    wr_be32(out, 8, 0);
    wr_be32(out, 12, sb.block_size);
    wr_be32(out, 16, sb.maxlen);
    wr_be32(out, 20, sb.first);
    wr_be32(out, 24, sb.sequence);
    wr_be32(out, 28, sb.start);
    wr_be32(out, 32, sb.errno as u32);
    wr_be32(out, 36, sb.feature_compat);
    wr_be32(out, 40, sb.feature_incompat);
    wr_be32(out, 44, sb.feature_ro_compat);
    out[48..64].copy_from_slice(&sb.uuid);
    wr_be32(out, 64, sb.nr_users);
    wr_be32(out, 68, sb.dynsuper);
    wr_be32(out, 72, sb.max_transaction);
    wr_be32(out, 76, sb.max_trans_data);
    out[80] = sb.checksum_type;
    wr_be32(out, 84, sb.num_fc_blks);
    if sb.has_csum() {
        // Semilla ~0, no UUID: ver superblock_checksum_ok.
        let mut c = crc32c(!0, &out[..SB_CHECKSUM_OFF]);
        c = crc32c(c, &[0u8; 4]);
        c = crc32c(c, &out[SB_CHECKSUM_OFF + 4..1024]);
        wr_be32(out, SB_CHECKSUM_OFF, c);
    }
}

/// Un tag de descriptor: a qué bloque del fs corresponde el dato que
/// sigue en el journal, con sus flags y su checksum (v2: low 16 bits
/// en `csum`; v3: 32 bits completos; sin checksum: 0).
#[derive(Clone, Copy, Default)]
pub struct Tag {
    pub blocknr: u64,
    pub flags: u32,
    pub csum: u32,
}

fn parse_tag_at(buf: &[u8], sb: &JournalSuperblock, pos: usize) -> Option<Tag> {
    let tb = sb.tag_bytes();
    if pos.checked_add(tb)? > buf.len() {
        return None;
    }
    let blocknr_lo = rd_be32(buf, pos)? as u64;
    let (flags, csum, high) = if sb.is_csum_v3() {
        (
            rd_be32(buf, pos + 4)?,
            rd_be32(buf, pos + 12)?,
            rd_be32(buf, pos + 8)? as u64,
        )
    } else {
        (
            rd_be16(buf, pos + 6)? as u32,
            rd_be16(buf, pos + 4)? as u32,
            if sb.is_64bit() {
                rd_be32(buf, pos + 8)? as u64
            } else {
                0
            },
        )
    };
    Some(Tag {
        blocknr: blocknr_lo | (high << 32),
        flags,
        csum,
    })
}

/// Cuenta los tags de un descriptor: `(total, con_datos)`. Cada tag
/// consume exactamente UN bloque de datos en el log, también los
/// DELETED: Linux (`fs/jbd2/recovery.c`, v7.4-rc3) no mira el flag
/// en absoluto — `count_tags` cuenta todos los tags y
/// `jbd2_do_replay` hace `io_block = (*next_log_block)++` por cada
/// tag sin excepción; nada en `fs/jbd2/` pone ni lee
/// `JBD2_FLAG_DELETED`, solo existe el `#define`. `None` si la lista
/// no termina en LAST_TAG dentro del bloque o cualquier tag se sale
/// del área (sin contar la cola).
pub fn count_tags(buf: &[u8], sb: &JournalSuperblock) -> Option<(usize, usize)> {
    let bs = sb.block_size as usize;
    if buf.len() < bs {
        return None;
    }
    let end = bs - sb.tail_bytes();
    let tb = sb.tag_bytes();
    let mut pos = 12usize;
    let mut total = 0usize;
    loop {
        if pos.checked_add(tb)? > end {
            return None;
        }
        let tag = parse_tag_at(buf, sb, pos)?;
        pos += tb;
        if tag.flags & FLAG_SAME_UUID == 0 {
            pos = pos.checked_add(16)?;
            if pos > end {
                return None;
            }
        }
        total += 1;
        if tag.flags & FLAG_LAST_TAG != 0 {
            return Some((total, total));
        }
        if total > (bs - 12) / 8 {
            return None; // no puede haber más tags que caben: corrupto
        }
    }
}

/// El tag `index` (0-based) de un descriptor, con su nº de slot de
/// datos (el tag n-ésimo va al bloque de datos n-ésimo tras el
/// descriptor, sin excepción — ver `count_tags`).
pub fn read_tag(buf: &[u8], sb: &JournalSuperblock, index: usize) -> Option<(Tag, usize)> {
    let bs = sb.block_size as usize;
    if buf.len() < bs {
        return None;
    }
    let end = bs - sb.tail_bytes();
    let tb = sb.tag_bytes();
    let mut pos = 12usize;
    let mut i = 0usize;
    loop {
        if pos.checked_add(tb)? > end {
            return None;
        }
        let tag = parse_tag_at(buf, sb, pos)?;
        if i == index {
            return Some((tag, i));
        }
        pos += tb;
        if tag.flags & FLAG_SAME_UUID == 0 {
            pos = pos.checked_add(16)?;
            if pos > end {
                return None;
            }
        }
        if tag.flags & FLAG_LAST_TAG != 0 {
            return None;
        }
        i += 1;
    }
}

/// Checksum de un tag de datos: `crc32c(uuid+seq+bloque)` — semilla
/// UUID, luego el seq en BE, luego el bloque tal como está en el
/// journal (forma escapada). Sin v2/v3 siempre true.
pub fn tag_checksum_ok(
    seed: u32,
    sb: &JournalSuperblock,
    seq: u32,
    data: &[u8],
    tag: &Tag,
) -> bool {
    if !sb.has_csum() {
        return true;
    }
    let mut c = crc32c(seed, &seq.to_be_bytes());
    c = crc32c(c, data);
    if sb.is_csum_v3() {
        c == tag.csum
    } else {
        (c as u16) as u32 == tag.csum
    }
}

/// Checksum de cola de un descriptor: `crc32c(uuid+bloque)` con la
/// cola a cero. Sin v2/v3 siempre true.
pub fn descr_checksum_ok(buf: &[u8], sb: &JournalSuperblock, seed: u32) -> bool {
    if !sb.has_csum() {
        return true;
    }
    let bs = sb.block_size as usize;
    if buf.len() < bs || bs < 4 {
        return false;
    }
    let stored = match rd_be32(buf, bs - 4) {
        Some(v) => v,
        None => return false,
    };
    let mut c = crc32c(seed, &buf[..bs - 4]);
    c = crc32c(c, &[0u8; 4]);
    c == stored
}

/// Commit parseado: secuencia y hora del commit.
#[derive(Clone, Copy)]
pub struct CommitInfo {
    // Parseado para validar (el seq se comprueba en parse_header);
    // solo sec/nsec se consumen en el recovery.
    #[allow(dead_code)]
    pub sequence: u32,
    pub sec: u64,
    pub nsec: u32,
}

/// Parse + verificación de un commit: magic/tipo/seq y, con v2/v3,
/// `h_chksum_type == 4`, `h_chksum_size == 4` y
/// `crc32c(uuid+bloque)` **sobre el bloque entero** con
/// `h_chksum[0]` a cero.
pub fn parse_commit(buf: &[u8], sb: &JournalSuperblock, seed: u32) -> Option<CommitInfo> {
    let bs = sb.block_size as usize;
    if buf.len() < bs || bs < 60 {
        return None;
    }
    let (btype, seq) = parse_header(buf)?;
    if btype != COMMIT_BLOCK {
        return None;
    }
    if sb.has_csum() {
        if buf[12] != CRC32C_CHKSUM || buf[13] != 4 {
            return None;
        }
        let stored = rd_be32(buf, 16)?;
        let mut c = crc32c(seed, &buf[..16]);
        c = crc32c(c, &[0u8; 4]);
        c = crc32c(c, &buf[20..bs]);
        if c != stored {
            return None;
        }
    }
    Some(CommitInfo {
        sequence: seq,
        sec: rd_be64(buf, 48)?,
        nsec: rd_be32(buf, 56)?,
    })
}

/// Recorre los registros de un revoke: `r_count` bytes usados,
/// registros u32 (u64 con 64BIT) desde el offset 16. Con v2/v3 se
/// verifica la cola antes de entregar nada. `None` si el header,
/// `r_count` o el checksum no cuadran.
pub fn walk_revoke(
    buf: &[u8],
    sb: &JournalSuperblock,
    seed: u32,
    mut f: impl FnMut(u64) -> bool,
) -> Option<usize> {
    let bs = sb.block_size as usize;
    if buf.len() < bs || bs < 16 {
        return None;
    }
    let (btype, _seq) = parse_header(buf)?;
    if btype != REVOKE_BLOCK {
        return None;
    }
    let r_count = rd_be32(buf, 12)? as usize;
    let rec = if sb.is_64bit() { 8 } else { 4 };
    if r_count < 16 || r_count > bs - sb.tail_bytes() || !(r_count - 16).is_multiple_of(rec) {
        return None;
    }
    if sb.has_csum() && !descr_checksum_ok(buf, sb, seed) {
        return None;
    }
    let mut n = 0usize;
    let mut off = 16usize;
    while off < r_count {
        let blocknr = if sb.is_64bit() {
            rd_be64(buf, off)?
        } else {
            rd_be32(buf, off)? as u64
        };
        n += 1;
        if !f(blocknr) {
            return Some(n);
        }
        off += rec;
    }
    Some(n)
}

fn wr_be64(b: &mut [u8], off: usize, v: u64) {
    if let Some(s) = b.get_mut(off..off + 8) {
        s.copy_from_slice(&v.to_be_bytes());
    }
}

/// Acceso al journal + al fs. El log se direcciona por índice de
/// journal (0 = superblock); el home por nº de bloque del fs.
/// (El tamaño de bloque del journal y del fs coinciden en ext3.)
pub trait JournalIo {
    fn block_size(&self) -> usize;
    /// Bloques totales del journal, superblock incluido (`s_maxlen`).
    fn journal_blocks(&self) -> u32;
    fn read_log(&self, idx: u32, buf: &mut [u8]) -> bool;
    fn write_log(&mut self, idx: u32, buf: &[u8]) -> bool;
    fn read_home(&self, phys: u64, buf: &mut [u8]) -> bool;
    fn write_home(&mut self, phys: u64, buf: &[u8]) -> bool;
}

/// `JournalIo` sobre un `&mut [u8]` plano: el journal ocupa los
/// bloques `[jstart, jstart + jlen)` y el home es toda la imagen por
/// nº de bloque absoluto. Para tests host y self-test de arranque.
pub struct MemJournal<'a> {
    pub data: &'a mut [u8],
    pub jstart: u32,
    pub jlen: u32,
    pub block_size: usize,
}

impl MemJournal<'_> {
    fn read_abs(&self, phys: u64, buf: &mut [u8]) -> bool {
        let Some(off) = phys
            .checked_mul(self.block_size as u64)
            .and_then(|o| usize::try_from(o).ok())
        else {
            return false;
        };
        match self.data.get(off..off + buf.len()) {
            Some(s) => {
                buf.copy_from_slice(s);
                true
            }
            None => false,
        }
    }
    fn write_abs(&mut self, phys: u64, buf: &[u8]) -> bool {
        let Some(off) = phys
            .checked_mul(self.block_size as u64)
            .and_then(|o| usize::try_from(o).ok())
        else {
            return false;
        };
        match self.data.get_mut(off..off + buf.len()) {
            Some(s) => {
                s.copy_from_slice(buf);
                true
            }
            None => false,
        }
    }
}

impl JournalIo for MemJournal<'_> {
    fn block_size(&self) -> usize {
        self.block_size
    }
    fn journal_blocks(&self) -> u32 {
        self.jlen
    }
    fn read_log(&self, idx: u32, buf: &mut [u8]) -> bool {
        self.read_abs(self.jstart as u64 + idx as u64, buf)
    }
    fn write_log(&mut self, idx: u32, buf: &[u8]) -> bool {
        self.write_abs(self.jstart as u64 + idx as u64, buf)
    }
    fn read_home(&self, phys: u64, buf: &mut [u8]) -> bool {
        self.read_abs(phys, buf)
    }
    fn write_home(&mut self, phys: u64, buf: &[u8]) -> bool {
        self.write_abs(phys, buf)
    }
}

/// Formatea un journal limpio (superblock V2, `s_start = 0`,
/// `s_sequence = 1`) en el bloque 0 del log. No borra el resto del
/// log (como `lazy_journal_init`: el recovery se apoya en secuencia
/// + checksum, no en ceros). `scratch` debe tener `block_size` bytes.
pub fn format<I: JournalIo>(
    io: &mut I,
    block_size: usize,
    maxlen: u32,
    uuid: [u8; 16],
    incompat: u32,
    scratch: &mut [u8],
) -> Option<JournalSuperblock> {
    if !(MIN_BLOCK..=MAX_BLOCK).contains(&block_size)
        || !block_size.is_power_of_two()
        || scratch.len() < block_size
        || maxlen < 8
        || maxlen > io.journal_blocks()
    {
        return None;
    }
    let sb = JournalSuperblock {
        version: SUPERBLOCK_V2,
        block_size: block_size as u32,
        maxlen,
        first: 1,
        sequence: 1,
        start: 0,
        errno: 0,
        feature_compat: 0,
        feature_incompat: incompat,
        feature_ro_compat: 0,
        uuid,
        nr_users: 1,
        dynsuper: 0,
        max_transaction: (maxlen / 4).max(1),
        max_trans_data: (maxlen / 4).max(1),
        checksum_type: if incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3) != 0 {
            CRC32C_CHKSUM
        } else {
            0
        },
        num_fc_blks: 0,
        checksum: 0,
    };
    if !sb.supported() {
        return None;
    }
    scratch[..block_size].fill(0);
    write_superblock(&sb, scratch);
    if !io.write_log(0, &scratch[..block_size]) {
        return None;
    }
    Some(sb)
}

/// Una transacción confirmada encontrada en el scan.
#[derive(Clone, Copy, Default)]
struct TxnMeta {
    seq: u32,
    start_idx: u32,
    end_idx: u32,
    n_data: u32,
}

/// Un registro de revoke: bloque revocado en la transacción `seq`.
#[derive(Clone, Copy, Default)]
struct RevokeRec {
    blocknr: u64,
    seq: u32,
}

/// Resultado de `recover()`.
#[derive(Default)]
pub struct RecoveryInfo {
    pub replayed_txns: u32,
    pub replayed_blocks: u32,
    pub revoke_hits: u32,
    /// Hora del último commit reaplicado (la que Linux guarda en
    /// `info.last_trans_commit_time` para distinguir journals
    /// obsoletos tras un reformateo).
    pub last_commit_sec: u64,
    pub last_commit_nsec: u32,
    /// Había una cola rota (transacción sin commit) que se descartó.
    pub torn: bool,
    /// El recovery falló a mitad (checksum o I/O): no montar RW.
    /// Puede haber replay parcial en home; `needs_recovery` sigue.
    pub failed: bool,
    /// Orphan inodes deleted by mount-time orphan cleanup
    /// (run-652, filled by ext2::mount_recover, not the motor).
    pub orphans_deleted: u32,
    /// Orphans left on the list (truncate pending or ineligible).
    pub orphans_kept: u32,
}

/// Comparación de tids con wrap (`tid_gt` de Linux).
fn tid_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// Un journal abierto: superblock + cabezas de escritura/lectura.
/// Una sola transacción abierta a la vez; `begin` exige haber pasado
/// por `recover()` si el superblock traía `s_start != 0`.
pub struct Journal<'a, I: JournalIo> {
    io: &'a mut I,
    sb: JournalSuperblock,
    seed: u32,
    head: u32,
    next_seq: u32,
    needs_recovery: bool,
    /// Bloques del log ocupados por transacciones sin checkpoint.
    used: u32,
    /// Transacción sin checkpoint más antigua `(inicio, seq)`: es lo
    /// que el superblock en disco apunta (`s_start`/`s_sequence`).
    /// Sin ella, un corte tras un commit perdería la transacción:
    /// el superblock se actualiza en cada `commit()` y se limpia en
    /// `checkpoint()`/`recover()`.
    oldest: Option<(u32, u32)>,
    tx_open: bool,
    tx_seq: u32,
    tx_start: u32,
    /// Slot reservado del descriptor en curso (`None` si aún no se
    /// reservó: el slot se reserva perezosamente en el primer
    /// `append` tras un flush, para no dejar huecos sin escribir
    /// entre los datos y el commit — un hueco haría que el scan
    /// parase antes del commit y la transacción se perdiera).
    tx_desc_idx: Option<u32>,
    tx_tags: [Tag; MAX_STAGE_TAGS],
    tx_ntags: usize,
    tx_revokes: [u64; MAX_STAGE_REVOKE],
    tx_nrevokes: usize,
    tx_data_blocks: u32,
    tx_used: u32,
}

impl<'a, I: JournalIo> Journal<'a, I> {
    /// Abre el journal del bloque 0 del log. No recupera: si
    /// `s_start != 0`, `begin()` se niega hasta `recover()`.
    pub fn open(io: &'a mut I) -> Option<Self> {
        let bs = io.block_size();
        if !(MIN_BLOCK..=MAX_BLOCK).contains(&bs) {
            return None;
        }
        let mut buf = [0u8; MAX_BLOCK];
        if !io.read_log(0, &mut buf[..bs]) {
            return None;
        }
        let sb = parse_superblock(&buf[..bs])?;
        if sb.block_size as usize != bs || sb.maxlen > io.journal_blocks() {
            return None;
        }
        let needs_recovery = sb.start != 0;
        let oldest = if needs_recovery {
            Some((sb.start, sb.sequence))
        } else {
            None
        };
        Some(Journal {
            seed: csum_seed(&sb.uuid),
            head: if needs_recovery { sb.start } else { sb.first },
            next_seq: sb.sequence,
            needs_recovery,
            io,
            sb,
            used: 0,
            oldest,
            tx_open: false,
            tx_seq: 0,
            tx_start: 0,
            tx_desc_idx: None,
            tx_tags: [Tag::default(); MAX_STAGE_TAGS],
            tx_ntags: 0,
            tx_revokes: [0u64; MAX_STAGE_REVOKE],
            tx_nrevokes: 0,
            tx_data_blocks: 0,
            tx_used: 0,
        })
    }

    pub fn superblock(&self) -> JournalSuperblock {
        self.sb
    }
    pub fn needs_recovery(&self) -> bool {
        self.needs_recovery
    }
    pub fn next_sequence(&self) -> u32 {
        self.next_seq
    }

    fn next_idx(&self, idx: u32) -> u32 {
        if idx + 1 >= self.sb.maxlen {
            self.sb.first
        } else {
            idx + 1
        }
    }
    fn advance(&self, mut idx: u32, n: u32) -> u32 {
        for _ in 0..n {
            idx = self.next_idx(idx);
        }
        idx
    }

    // ---- escritura ----

    /// Empieza una transacción. Falso si hace falta recovery, ya hay
    /// una abierta, o no quedan al menos 4 bloques libres.
    pub fn begin(&mut self) -> bool {
        if self.needs_recovery || self.tx_open {
            return false;
        }
        if self.used + 4 > self.sb.log_len() {
            return false;
        }
        self.tx_seq = self.next_seq;
        self.tx_start = self.head;
        self.tx_desc_idx = None;
        self.tx_ntags = 0;
        self.tx_nrevokes = 0;
        self.tx_data_blocks = 0;
        self.tx_used = 0;
        self.tx_open = true;
        true
    }

    /// Añade un bloque de datos a la transacción abierta. El dato se
    /// escribe al log ya (el descriptor se vuelca al llenarse o en
    /// `commit`); un corte antes del commit lo deja huérfano y el
    /// scan lo ignora. Reescribir un bloque cancela su revoke previo
    /// en esta transacción. `scratch` (≥ block size) es el temporal
    /// del escape. Falso si no hay transacción abierta o no cabe.
    pub fn append(&mut self, blocknr: u64, data: &[u8], scratch: &mut [u8]) -> bool {
        let bs = self.sb.block_size as usize;
        if !self.tx_open || data.len() != bs || scratch.len() < bs {
            return false;
        }
        if let Some(p) = self.tx_revokes[..self.tx_nrevokes]
            .iter()
            .position(|&r| r == blocknr)
        {
            // swap_remove manual: los arrays no tienen Vec::swap_remove.
            self.tx_nrevokes -= 1;
            self.tx_revokes[p] = self.tx_revokes[self.tx_nrevokes];
        }
        if self.tx_ntags == MAX_STAGE_TAGS && !self.flush_descriptor(scratch, false) {
            return false;
        }
        if self.tx_desc_idx.is_none() {
            // Hueco para el descriptor Y para el dato: reservar sin
            // poder escribir el dato dejaría un slot sin escribir
            // entre los datos y el commit y el scan perdería la
            // transacción aunque el commit llegase.
            if self.used + 2 > self.sb.log_len() {
                return false;
            }
            self.tx_desc_idx = Some(self.head);
            self.head = self.next_idx(self.head);
            self.used += 1;
            self.tx_used += 1;
        }
        if self.used + 1 > self.sb.log_len() {
            return false;
        }
        let mut flags = 0u32;
        let stored: &[u8] = if data[..4] == MAGIC.to_be_bytes() {
            scratch[..bs].copy_from_slice(data);
            scratch[..4].fill(0);
            flags |= FLAG_ESCAPE;
            &scratch[..bs]
        } else {
            data
        };
        let csum = if self.sb.has_csum() {
            let c = crc32c(self.seed, &self.tx_seq.to_be_bytes());
            crc32c(c, stored)
        } else {
            0
        };
        if !self.io.write_log(self.head, stored) {
            return false;
        }
        self.head = self.next_idx(self.head);
        self.used += 1;
        self.tx_used += 1;
        self.tx_tags[self.tx_ntags] = Tag {
            blocknr,
            flags,
            csum,
        };
        self.tx_ntags += 1;
        self.tx_data_blocks += 1;
        true
    }

    /// Revoca un bloque en la transacción abierta (su versión vieja
    /// del log no se reaplica). Falso si no hay transacción o el
    /// cupo (32) se agotó: confirmar y abrir otra.
    // API pública del motor: el bin del kernel aún no la llama (la
    // usan el hosttest y el futuro cableado ext2); sin el allow,
    // clippy la marca dead_code en el target UEFI.
    #[allow(dead_code)]
    pub fn revoke(&mut self, blocknr: u64) -> bool {
        if !self.tx_open {
            return false;
        }
        if self.tx_revokes[..self.tx_nrevokes].contains(&blocknr) {
            return true;
        }
        if self.tx_nrevokes == MAX_STAGE_REVOKE {
            return false;
        }
        self.tx_revokes[self.tx_nrevokes] = blocknr;
        self.tx_nrevokes += 1;
        true
    }

    /// Confirma la transacción: vuelca el descriptor pendiente, el
    /// bloque revoke si lo hay y el commit con checksum y hora. Una
    /// transacción vacía (sin datos ni revokes) es un no-op: no
    /// consume secuencia. Si algo falla, la transacción queda muerta
    /// (llamar a `abort()` antes de seguir).
    pub fn commit(&mut self, sec: u64, nsec: u32, scratch: &mut [u8]) -> bool {
        let bs = self.sb.block_size as usize;
        if !self.tx_open || scratch.len() < bs {
            return false;
        }
        // Un descriptor reservado sin tags solo ocurre si un `append`
        // falló a mitad: confirmar aquí dejaría un hueco sin escribir
        // entre los datos y el commit. Negarse; el llamador aborta.
        // (Va ANTES del no-op de abajo: un append fallido deja desc
        // reservado con 0 tags y 0 datos, y el no-op lo confirmaría
        // como si nada — dejando el hueco.)
        if self.tx_desc_idx.is_some() && self.tx_ntags == 0 {
            self.tx_open = false;
            return false;
        }
        if self.tx_data_blocks == 0 && self.tx_nrevokes == 0 {
            self.tx_open = false;
            return true;
        }
        if !self.flush_descriptor(scratch, true) {
            self.tx_open = false;
            return false;
        }
        if self.tx_nrevokes > 0 {
            if self.used + 1 > self.sb.log_len() {
                self.tx_open = false;
                return false;
            }
            scratch[..bs].fill(0);
            wr_be32(scratch, 0, MAGIC);
            wr_be32(scratch, 4, REVOKE_BLOCK);
            wr_be32(scratch, 8, self.tx_seq);
            let rec = if self.sb.is_64bit() { 8 } else { 4 };
            let r_count = 16 + self.tx_nrevokes * rec;
            if r_count > bs - self.sb.tail_bytes() {
                self.tx_open = false;
                return false;
            }
            wr_be32(scratch, 12, r_count as u32);
            for i in 0..self.tx_nrevokes {
                if self.sb.is_64bit() {
                    wr_be64(scratch, 16 + i * 8, self.tx_revokes[i]);
                } else {
                    wr_be32(scratch, 16 + i * 4, self.tx_revokes[i] as u32);
                }
            }
            if self.sb.has_csum() {
                let mut c = crc32c(self.seed, &scratch[..bs - 4]);
                c = crc32c(c, &[0u8; 4]);
                wr_be32(scratch, bs - 4, c);
            }
            if !self.io.write_log(self.head, &scratch[..bs]) {
                self.tx_open = false;
                return false;
            }
            self.head = self.next_idx(self.head);
            self.used += 1;
            self.tx_used += 1;
        }
        if self.used + 1 > self.sb.log_len() {
            self.tx_open = false;
            return false;
        }
        scratch[..bs].fill(0);
        wr_be32(scratch, 0, MAGIC);
        wr_be32(scratch, 4, COMMIT_BLOCK);
        wr_be32(scratch, 8, self.tx_seq);
        wr_be64(scratch, 48, sec);
        wr_be32(scratch, 56, nsec);
        if self.sb.has_csum() {
            scratch[12] = CRC32C_CHKSUM;
            scratch[13] = 4;
            let mut c = crc32c(self.seed, &scratch[..16]);
            c = crc32c(c, &[0u8; 4]);
            c = crc32c(c, &scratch[20..bs]);
            wr_be32(scratch, 16, c);
        }
        if !self.io.write_log(self.head, &scratch[..bs]) {
            self.tx_open = false;
            return false;
        }
        self.head = self.next_idx(self.head);
        self.used += 1;
        self.tx_used += 1;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.tx_open = false;
        // El commit es durable solo si el superblock en disco apunta
        // a la transacción sin checkpoint más antigua: sin esto, un
        // corte perdería lo confirmado (`s_start` seguiría en 0).
        if self.oldest.is_none() {
            self.oldest = Some((self.tx_start, self.tx_seq));
        }
        if let Some((start, seq)) = self.oldest {
            self.sb.start = start;
            self.sb.sequence = seq;
            self.sb.errno = 0;
            scratch[..bs].fill(0);
            write_superblock(&self.sb, scratch);
            if !self.io.write_log(0, &scratch[..bs]) {
                return false;
            }
        }
        true
    }

    /// Descarta la transacción abierta: `head` vuelve a su inicio y
    /// los bloques huérfanos quedan reutilizables.
    // API pública del motor (ver revoke): sin uso aún en el bin.
    #[allow(dead_code)]
    pub fn abort(&mut self) {
        if self.tx_open {
            if self.oldest == Some((self.tx_start, self.tx_seq)) {
                // El superblock en disco sigue apuntando al inicio
                // de esta transacción abortada: seguro (el scan la
                // descarta como rota al no ver commit), solo obsoleto.
                self.oldest = None;
            }
            self.head = self.tx_start;
            self.used = self.used.saturating_sub(self.tx_used);
            self.tx_open = false;
            self.tx_ntags = 0;
            self.tx_nrevokes = 0;
        }
    }

    /// Checkpoint: marca el log limpio (`s_start = 0`) en disco.
    /// Contrato del llamador: TODAS las transacciones del log están
    /// ya durables en home (p. ej. tras el `sync()` del rung 02);
    /// si no, un corte posterior perdería lo confirmado.
    // API pública del motor (ver revoke): sin uso aún en el bin.
    #[allow(dead_code)]
    pub fn checkpoint(&mut self, scratch: &mut [u8]) -> bool {
        let bs = self.sb.block_size as usize;
        if self.tx_open || scratch.len() < bs {
            return false;
        }
        self.sb.start = 0;
        self.sb.sequence = self.next_seq;
        self.sb.errno = 0;
        scratch[..bs].fill(0);
        write_superblock(&self.sb, scratch);
        if !self.io.write_log(0, &scratch[..bs]) {
            return false;
        }
        self.used = 0;
        self.oldest = None;
        true
    }

    /// Vuelca el descriptor en staging a su slot reservado. Con
    /// `last = false` el slot queda libre para el siguiente (`None`);
    /// con `true` (commit) no. Cada descriptor lleva LAST_TAG en su
    /// último tag.
    fn flush_descriptor(&mut self, scratch: &mut [u8], last: bool) -> bool {
        let Some(desc_idx) = self.tx_desc_idx else {
            return self.tx_ntags == 0;
        };
        if self.tx_ntags == 0 {
            return true;
        }
        let bs = self.sb.block_size as usize;
        if scratch.len() < bs {
            return false;
        }
        scratch[..bs].fill(0);
        wr_be32(scratch, 0, MAGIC);
        wr_be32(scratch, 4, DESCRIPTOR_BLOCK);
        wr_be32(scratch, 8, self.tx_seq);
        let mut pos = 12usize;
        for i in 0..self.tx_ntags {
            let tag = self.tx_tags[i];
            let mut flags = tag.flags;
            if i > 0 {
                flags |= FLAG_SAME_UUID;
            }
            // Linux marca LAST_TAG en el último tag de CADA bloque
            // descriptor, no solo en el último de la transacción
            // (fs/jbd2/recovery.c: count_tags cuenta tags por bloque
            // y se niega sin LAST_TAG). Con `last &&` aquí, un flush
            // intermedio dejaba un descriptor sin LAST_TAG y el scan
            // lo descartaba con cur=None: la cola rota no se marcaba
            // torn y la transacción se perdía en silencio. `last`
            // queda sin uso: se conserva la firma por los callers.
            if i + 1 == self.tx_ntags {
                flags |= FLAG_LAST_TAG;
            }
            let tb = self.sb.tag_bytes();
            let need = tb + if i == 0 { 16 } else { 0 };
            if pos + need > bs - self.sb.tail_bytes() {
                return false;
            }
            wr_be32(scratch, pos, tag.blocknr as u32);
            if self.sb.is_csum_v3() {
                wr_be32(scratch, pos + 4, flags);
                wr_be32(scratch, pos + 8, (tag.blocknr >> 32) as u32);
                wr_be32(scratch, pos + 12, tag.csum);
            } else {
                if let Some(s) = scratch.get_mut(pos + 4..pos + 6) {
                    s.copy_from_slice(&(tag.csum as u16).to_be_bytes());
                }
                if let Some(s) = scratch.get_mut(pos + 6..pos + 8) {
                    s.copy_from_slice(&(flags as u16).to_be_bytes());
                }
                if self.sb.is_64bit() {
                    wr_be32(scratch, pos + 8, (tag.blocknr >> 32) as u32);
                }
            }
            pos += tb;
            if i == 0 {
                scratch[pos..pos + 16].copy_from_slice(&self.sb.uuid);
                pos += 16;
            }
        }
        if self.sb.has_csum() {
            let mut c = crc32c(self.seed, &scratch[..bs - 4]);
            c = crc32c(c, &[0u8; 4]);
            wr_be32(scratch, bs - 4, c);
        }
        if !self.io.write_log(desc_idx, &scratch[..bs]) {
            return false;
        }
        self.tx_ntags = 0;
        self.tx_desc_idx = None;
        let _ = last;
        true
    }

    // ---- recovery ----

    /// Recupera el journal (`s_start != 0`): scan → verify → revoke
    /// → replay por pasadas de hasta 64 transacciones. Al final
    /// reinicia el log (`s_start = 0`, `head = first`) y escribe el
    /// superblock. Con `failed = true` no montar RW: el journal
    /// puede quedar a medias en home.
    pub fn recover(&mut self, scratch: &mut [u8], data_buf: &mut [u8]) -> RecoveryInfo {
        let mut info = RecoveryInfo::default();
        if !self.needs_recovery {
            return info;
        }
        let bs = self.sb.block_size as usize;
        if scratch.len() < bs || data_buf.len() < bs {
            info.failed = true;
            return info;
        }
        let mut pos = self.sb.start;
        let mut expect = self.sb.sequence;
        let mut passes = 0u32;
        loop {
            let (n, txns, next_pos, next_seq, torn, last_commit) =
                self.scan_pass(pos, expect, scratch);
            info.torn |= torn;
            if n == 0 {
                break;
            }
            if let Some(ci) = last_commit {
                info.last_commit_sec = ci.sec;
                info.last_commit_nsec = ci.nsec;
            }
            let Some((revokes, nrev)) = self.collect_revokes(pos, txns[n - 1].end_idx, scratch)
            else {
                info.failed = true;
                return info;
            };
            for txn in txns.iter().take(n) {
                match self.replay_txn(txn, &revokes, nrev, scratch, data_buf, true) {
                    Some(_) => {}
                    None => {
                        info.failed = true;
                        return info;
                    }
                }
            }
            for txn in txns.iter().take(n) {
                match self.replay_txn(txn, &revokes, nrev, scratch, data_buf, false) {
                    Some((blocks, hits)) => {
                        info.replayed_blocks += blocks;
                        info.revoke_hits += hits;
                    }
                    None => {
                        info.failed = true;
                        return info;
                    }
                }
            }
            info.replayed_txns += n as u32;
            pos = next_pos;
            expect = next_seq;
            passes += 1;
            if n < MAX_SCAN_TXNS {
                break;
            }
            if passes >= MAX_RECOVER_PASSES {
                info.torn = true;
                break;
            }
        }
        self.sb.start = 0;
        self.sb.sequence = expect;
        self.sb.errno = 0;
        scratch[..bs].fill(0);
        write_superblock(&self.sb, scratch);
        if !self.io.write_log(0, &scratch[..bs]) {
            info.failed = true;
            return info;
        }
        self.head = self.sb.first;
        self.next_seq = expect;
        self.used = 0;
        self.oldest = None;
        self.needs_recovery = false;
        info
    }

    /// PASS_SCAN: desde `pos` con secuencia esperada `expect`,
    /// recoge hasta 64 transacciones confirmadas. Devuelve
    /// `(n, txns, next_pos, next_seq, torn, último commit)`. Una
    /// transacción sin commit (cola rota) se descarta con
    /// `torn = true` y el scan se detiene ahí: el log es append-only.
    fn scan_pass(
        &mut self,
        pos: u32,
        expect: u32,
        scratch: &mut [u8],
    ) -> (
        usize,
        [TxnMeta; MAX_SCAN_TXNS],
        u32,
        u32,
        bool,
        Option<CommitInfo>,
    ) {
        let bs = self.sb.block_size as usize;
        let mut txns = [TxnMeta::default(); MAX_SCAN_TXNS];
        let mut n = 0usize;
        let mut idx = pos;
        let mut seq = expect;
        let mut cur: Option<TxnMeta> = None;
        let mut last_commit = None;
        let mut steps: u32 = 0;
        while steps < self.sb.log_len() {
            if !self.io.read_log(idx, &mut scratch[..bs]) {
                break;
            }
            let Some((btype, hseq)) = parse_header(&scratch[..bs]) else {
                break;
            };
            match btype {
                DESCRIPTOR_BLOCK if hseq == seq => {
                    if !descr_checksum_ok(&scratch[..bs], &self.sb, self.seed) {
                        break;
                    }
                    let Some((_total, data)) = count_tags(&scratch[..bs], &self.sb) else {
                        break;
                    };
                    if cur.is_none() {
                        cur = Some(TxnMeta {
                            seq,
                            start_idx: idx,
                            end_idx: idx,
                            n_data: 0,
                        });
                    }
                    if let Some(c) = cur.as_mut() {
                        c.n_data += data as u32;
                    }
                    idx = self.advance(idx, 1 + data as u32);
                    steps += 1 + data as u32;
                }
                REVOKE_BLOCK if hseq == seq => {
                    // Un revoke puede abrir la transacción (revoke
                    // sin descriptor) o continuarla; su checksum se
                    // verifica en la pasada de revokes.
                    if cur.is_none() {
                        cur = Some(TxnMeta {
                            seq,
                            start_idx: idx,
                            end_idx: idx,
                            n_data: 0,
                        });
                    }
                    idx = self.next_idx(idx);
                    steps += 1;
                }
                COMMIT_BLOCK if hseq == seq && cur.is_some() => {
                    let Some(ci) = parse_commit(&scratch[..bs], &self.sb, self.seed) else {
                        break;
                    };
                    last_commit = Some(ci);
                    if let Some(mut c) = cur.take() {
                        c.end_idx = idx;
                        txns[n] = c;
                        n += 1;
                    }
                    seq = seq.wrapping_add(1);
                    idx = self.next_idx(idx);
                    steps += 1;
                    if n == MAX_SCAN_TXNS {
                        return (n, txns, idx, seq, false, last_commit);
                    }
                }
                _ => break,
            }
        }
        (n, txns, idx, seq, cur.is_some(), last_commit)
    }

    /// PASS_REVOKE: recoge los registros de revoke entre `start` y
    /// `end` (ambos incluidos, con wrap). `None` si un revoke no
    /// verifica o hay más de 128 registros (negarse es más seguro
    /// que reaplicar a medias).
    fn collect_revokes(
        &mut self,
        start: u32,
        end: u32,
        scratch: &mut [u8],
    ) -> Option<([RevokeRec; MAX_REVOKE], usize)> {
        let bs = self.sb.block_size as usize;
        let mut revokes = [RevokeRec::default(); MAX_REVOKE];
        let mut nrev = 0usize;
        let mut overflow = false;
        let mut idx = start;
        let mut steps: u32 = 0;
        loop {
            steps += 1;
            if steps > self.sb.log_len() {
                return None;
            }
            if !self.io.read_log(idx, &mut scratch[..bs]) {
                return None;
            }
            if let Some((btype, hseq)) = parse_header(&scratch[..bs]) {
                if btype == REVOKE_BLOCK {
                    let seq = hseq;
                    let ok = walk_revoke(&scratch[..bs], &self.sb, self.seed, |b| {
                        if nrev >= MAX_REVOKE {
                            overflow = true;
                            return false;
                        }
                        revokes[nrev] = RevokeRec { blocknr: b, seq };
                        nrev += 1;
                        true
                    });
                    if ok.is_none() || overflow {
                        return None;
                    }
                }
            }
            if idx == end {
                break;
            }
            idx = self.next_idx(idx);
        }
        Some((revokes, nrev))
    }

    /// PASS_VERIFY (`dry_run`) y PASS_REPLAY de una transacción:
    /// re-recorre sus bloques, verifica cada tag checksum y, si no
    /// es simulacro, escribe en home lo no revocado. Devuelve
    /// `(bloques, revoke_hits)` o `None` si algo no cuadra.
    fn replay_txn(
        &mut self,
        txn: &TxnMeta,
        revokes: &[RevokeRec; MAX_REVOKE],
        nrev: usize,
        scratch: &mut [u8],
        data_buf: &mut [u8],
        dry_run: bool,
    ) -> Option<(u32, u32)> {
        let bs = self.sb.block_size as usize;
        let mut idx = txn.start_idx;
        let mut blocks = 0u32;
        let mut hits = 0u32;
        let mut visited: u32 = 0;
        loop {
            visited += 1;
            if visited > self.sb.log_len() {
                return None;
            }
            if !self.io.read_log(idx, &mut scratch[..bs]) {
                return None;
            }
            let (btype, hseq) = parse_header(&scratch[..bs])?;
            if hseq != txn.seq {
                return None;
            }
            match btype {
                DESCRIPTOR_BLOCK => {
                    let (total, data) = count_tags(&scratch[..bs], &self.sb)?;
                    for i in 0..total {
                        let (tag, slot) = read_tag(&scratch[..bs], &self.sb, i)?;
                        // Cada tag tiene su bloque de datos, también
                        // los DELETED (Linux no mira ese flag en el
                        // replay: `jbd2_do_replay` escribe el dato
                        // de cada tag; ver `count_tags`).
                        let didx = self.advance(idx, 1 + slot as u32);
                        if !self.io.read_log(didx, &mut data_buf[..bs]) {
                            return None;
                        }
                        if !tag_checksum_ok(self.seed, &self.sb, txn.seq, &data_buf[..bs], &tag) {
                            return None;
                        }
                        if self.is_revoked(revokes, nrev, tag.blocknr, txn.seq) {
                            hits += 1;
                            continue;
                        }
                        if !dry_run {
                            if tag.flags & FLAG_ESCAPE != 0 {
                                data_buf[..4].copy_from_slice(&MAGIC.to_be_bytes());
                            }
                            if !self.io.write_home(tag.blocknr, &data_buf[..bs]) {
                                return None;
                            }
                        }
                        blocks += 1;
                    }
                    idx = self.advance(idx, 1 + data as u32);
                }
                REVOKE_BLOCK => {
                    idx = self.next_idx(idx);
                }
                COMMIT_BLOCK => {
                    if idx != txn.end_idx {
                        return None;
                    }
                    return Some((blocks, hits));
                }
                _ => return None,
            }
            if idx == self.next_idx(txn.end_idx) {
                return None; // se acabaron los bloques sin ver el commit
            }
        }
    }

    fn is_revoked(
        &self,
        revokes: &[RevokeRec; MAX_REVOKE],
        nrev: usize,
        blocknr: u64,
        seq: u32,
    ) -> bool {
        revokes[..nrev]
            .iter()
            .any(|r| r.blocknr == blocknr && tid_gt(r.seq, seq))
    }
}

/// Self-test adversarial (estilo `ext2::hostile_selftest`): se
/// construye todo en el stack, sin imagen válida de entrada.
/// Comprueba superblock con magic malo, incompat no soportado,
/// checksum de superblock corrupto, descriptor con checksum malo,
/// commit manipulado y descriptor sin LAST_TAG.
pub fn hostile_selftest() -> bool {
    let uuid = [0x42u8; 16];
    let mut sb_buf = [0u8; 1024];
    let sb = JournalSuperblock {
        version: SUPERBLOCK_V2,
        block_size: 1024,
        maxlen: 1024,
        first: 1,
        sequence: 1,
        start: 0,
        errno: 0,
        feature_compat: 0,
        feature_incompat: INCOMPAT_REVOKE | INCOMPAT_CSUM_V3 | INCOMPAT_64BIT,
        feature_ro_compat: 0,
        uuid,
        nr_users: 1,
        dynsuper: 0,
        max_transaction: 256,
        max_trans_data: 256,
        checksum_type: CRC32C_CHKSUM,
        num_fc_blks: 0,
        checksum: 0,
    };
    if !sb.supported() {
        return false;
    }
    write_superblock(&sb, &mut sb_buf);
    if parse_superblock(&sb_buf).is_none() {
        return false;
    }
    // 1. Magic malo.
    let mut bad = sb_buf;
    bad[0] = 0;
    if parse_superblock(&bad).is_some() {
        return false;
    }
    // 2. FAST_COMMIT no soportado.
    let mut bad2 = sb_buf;
    let incompat =
        (INCOMPAT_REVOKE | INCOMPAT_CSUM_V3 | INCOMPAT_64BIT | INCOMPAT_FAST_COMMIT).to_be_bytes();
    bad2[40..44].copy_from_slice(&incompat);
    // Re-sellar el checksum para que el rechazo sea por features.
    let seed = csum_seed(&uuid);
    let mut c = crc32c(seed, &bad2[..SB_CHECKSUM_OFF]);
    c = crc32c(c, &[0u8; 4]);
    c = crc32c(c, &bad2[SB_CHECKSUM_OFF + 4..1024]);
    bad2[SB_CHECKSUM_OFF..SB_CHECKSUM_OFF + 4].copy_from_slice(&c.to_be_bytes());
    if parse_superblock(&bad2).is_some() {
        return false;
    }
    // 3. Checksum de superblock corrupto.
    let mut bad3 = sb_buf;
    bad3[100] ^= 0xff;
    if parse_superblock(&bad3).is_some() {
        return false;
    }
    // 4. Descriptor con checksum malo.
    let mut desc = [0u8; 1024];
    wr_be32(&mut desc, 0, MAGIC);
    wr_be32(&mut desc, 4, DESCRIPTOR_BLOCK);
    wr_be32(&mut desc, 8, 1);
    wr_be32(&mut desc, 12, 7);
    wr_be32(&mut desc, 16, FLAG_LAST_TAG | FLAG_SAME_UUID);
    wr_be32(&mut desc, 20, 0);
    wr_be32(&mut desc, 24, 0xdead_beef);
    let mut c = crc32c(seed, &desc[..1020]);
    c = crc32c(c, &[0u8; 4]);
    wr_be32(&mut desc, 1020, c);
    if !descr_checksum_ok(&desc, &sb, seed) {
        return false;
    }
    desc[100] ^= 0x01;
    if descr_checksum_ok(&desc, &sb, seed) {
        return false;
    }
    // 5. Commit manipulado (checksum sobre el bloque entero).
    let mut commit = [0u8; 1024];
    wr_be32(&mut commit, 0, MAGIC);
    wr_be32(&mut commit, 4, COMMIT_BLOCK);
    wr_be32(&mut commit, 8, 1);
    commit[12] = CRC32C_CHKSUM;
    commit[13] = 4;
    wr_be64(&mut commit, 48, 1_700_000_000);
    let mut c = crc32c(seed, &commit[..16]);
    c = crc32c(c, &[0u8; 4]);
    c = crc32c(c, &commit[20..1024]);
    wr_be32(&mut commit, 16, c);
    if parse_commit(&commit, &sb, seed).is_none() {
        return false;
    }
    commit[500] ^= 0x01;
    if parse_commit(&commit, &sb, seed).is_some() {
        return false;
    }
    // 6. Descriptor sin LAST_TAG: count_tags debe negarse.
    let mut desc2 = [0u8; 1024];
    wr_be32(&mut desc2, 0, MAGIC);
    wr_be32(&mut desc2, 4, DESCRIPTOR_BLOCK);
    wr_be32(&mut desc2, 8, 1);
    wr_be32(&mut desc2, 12, 7);
    wr_be32(&mut desc2, 16, FLAG_SAME_UUID);
    wr_be32(&mut desc2, 20, 0);
    wr_be32(&mut desc2, 24, 0);
    count_tags(&desc2, &sb).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];

    fn img(blocks: usize) -> Vec<u8> {
        vec![0u8; blocks * 1024]
    }

    fn scratch() -> Vec<u8> {
        vec![0u8; 1024]
    }

    // Dos lifetimes: 'a es el préstamo de la imagen dentro de
    // MemJournal, 'b el préstamo de `mj` por el Journal. Con un
    // solo 'a (`&'a mut MemJournal<'a>`) el préstamo de `mj` se
    // unificaba con la vida de la imagen y `drop(j)`/`drop(mj)` no
    // lo liberaban (E0503/E0505/E0499 en todos los tests).
    fn open_journal<'a, 'b>(mj: &'b mut MemJournal<'a>) -> Journal<'b, MemJournal<'a>> {
        Journal::open(mj).expect("open journal")
    }

    fn home_is(img: &[u8], phys: u64, byte: u8) -> bool {
        let off = phys as usize * 1024;
        img[off..off + 1024].iter().all(|&b| b == byte)
    }

    #[test]
    fn superblock_roundtrip_and_tamper() {
        let mut image = img(64);
        let mut mj = MemJournal {
            data: &mut image,
            jstart: 0,
            jlen: 32,
            block_size: 1024,
        };
        let mut sc = scratch();
        let sb = format(
            &mut mj,
            1024,
            32,
            UUID,
            INCOMPAT_REVOKE | INCOMPAT_CSUM_V3 | INCOMPAT_64BIT,
            &mut sc,
        )
        .expect("format v3");
        assert_eq!(sb.block_size, 1024);
        assert_eq!(sb.maxlen, 32);
        assert_eq!(sb.first, 1);
        assert_eq!(sb.sequence, 1);
        assert_eq!(sb.start, 0);
        assert_eq!(sb.tag_bytes(), 16);
        let j = open_journal(&mut mj);
        assert_eq!(j.superblock().maxlen, 32);
        assert!(!j.needs_recovery());
        drop(j);
        // Magic corrupto -> no abre.
        mj.data[0] = 0;
        assert!(Journal::open(&mut mj).is_none());
        mj.data[0] = 0xc0;
        assert!(Journal::open(&mut mj).is_some());
        // Un byte del cuerpo con checksum v3 -> no abre.
        mj.data[100] ^= 0xff;
        assert!(Journal::open(&mut mj).is_none());
    }

    #[test]
    fn plain_journal_has_no_checksums() {
        let mut image = img(64);
        let mut mj = MemJournal {
            data: &mut image,
            jstart: 0,
            jlen: 32,
            block_size: 1024,
        };
        let mut sc = scratch();
        let sb = format(&mut mj, 1024, 32, UUID, INCOMPAT_REVOKE, &mut sc).expect("format");
        assert_eq!(sb.tag_bytes(), 8);
        assert!(!sb.has_csum());
        assert_eq!(sb.checksum_type, 0);
    }

    #[test]
    fn write_commit_crash_recover() {
        let mut image = img(64);
        let incompat = INCOMPAT_REVOKE | INCOMPAT_CSUM_V3 | INCOMPAT_64BIT;
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 32,
                block_size: 1024,
            };
            let mut sc = scratch();
            format(&mut mj, 1024, 32, UUID, incompat, &mut sc).expect("format");
            let mut j = open_journal(&mut mj);
            assert!(j.begin());
            assert!(j.append(40, &[0x41u8; 1024], &mut sc));
            assert!(j.append(41, &[0x42u8; 1024], &mut sc));
            assert!(j.commit(1_700_000_000, 0, &mut sc));
            // Corte simulado: sin checkpoint, se suelta el Journal.
        }
        // Home todavía no tiene los datos.
        assert!(!home_is(&image, 40, 0x41));
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 32,
                block_size: 1024,
            };
            let mut j = open_journal(&mut mj);
            assert!(j.needs_recovery());
            assert!(!j.begin(), "begin se niega antes de recover");
            let mut sc = scratch();
            let mut data = scratch();
            let info = j.recover(&mut sc, &mut data);
            assert!(!info.failed);
            assert_eq!(info.replayed_txns, 1);
            assert_eq!(info.replayed_blocks, 2);
            assert!(!j.needs_recovery());
            assert_eq!(j.superblock().start, 0);
            assert_eq!(j.next_sequence(), 2);
        }
        assert!(home_is(&image, 40, 0x41));
        assert!(home_is(&image, 41, 0x42));
    }

    // Regresión run-622: un tag DELETED consume su bloque de datos
    // como cualquier otro (Linux v7.4-rc3, `fs/jbd2/recovery.c`:
    // `count_tags` cuenta todos los tags y `jbd2_do_replay` avanza
    // un bloque por tag sin mirar el flag; nada en `fs/jbd2/` pone
    // ni lee JBD2_FLAG_DELETED). Antes del fix el replay saltaba el
    // bloque y el scan se desalineaba: la transacción se perdía
    // como torn. Journal plano (sin checksums) para poder parchear
    // el flag a mano sin recalcular colas.
    #[test]
    fn deleted_tag_consumes_data_block_like_linux() {
        const FLAG_DELETED: u16 = 0x0004; // JBD2_FLAG_DELETED, jbd2.h
        let mut image = img(64);
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 32,
                block_size: 1024,
            };
            let mut sc = scratch();
            format(&mut mj, 1024, 32, UUID, INCOMPAT_REVOKE, &mut sc).expect("format");
            let mut j = open_journal(&mut mj);
            assert!(j.begin());
            assert!(j.append(40, &[0x41u8; 1024], &mut sc));
            assert!(j.append(41, &[0x42u8; 1024], &mut sc));
            assert!(j.commit(1_700_000_000, 0, &mut sc));
            // Descriptor en el bloque 1 del log (first=1): tag
            // legacy de 8 B, el 1º lleva la UUID (16 B) detrás, el
            // 2º empieza en 12+8+16=36, sus flags u16 BE en +6.
            let sb = j.superblock();
            assert_eq!(count_tags(&image[1024..2048], &sb), Some((2, 2)));
            let (tag1, slot1) = read_tag(&image[1024..2048], &sb, 1).unwrap();
            assert_eq!(tag1.blocknr, 41);
            assert_eq!(slot1, 1);
        }
        // Parchea el flag DELETED en el 2º tag del descriptor.
        let flags_off = 1024 + 36 + 6;
        let old = u16::from_be_bytes([image[flags_off], image[flags_off + 1]]);
        image[flags_off..flags_off + 2].copy_from_slice(&(old | FLAG_DELETED).to_be_bytes());
        assert_eq!(count_tags(&image[1024..2048], &parse_superblock(&image[..1024]).unwrap()), Some((2, 2)));
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 32,
                block_size: 1024,
            };
            let mut j = open_journal(&mut mj);
            assert!(j.needs_recovery());
            let mut sc = scratch();
            let mut data = scratch();
            let info = j.recover(&mut sc, &mut data);
            assert!(!info.failed);
            assert!(!info.torn, "el tag DELETED no desalinéa el scan");
            assert_eq!(info.replayed_txns, 1);
            assert_eq!(info.replayed_blocks, 2, "el bloque DELETED también se reaplica");
        }
        assert!(home_is(&image, 40, 0x41));
        assert!(home_is(&image, 41, 0x42));
    }

    #[test]
    fn torn_transaction_is_discarded() {
        let mut image = img(96);
        let incompat = INCOMPAT_REVOKE | INCOMPAT_CSUM_V3;
        // Txn 1 confirmada; txn 2 con descriptor volcado (32 bloques
        // fuerzan el flush) pero sin commit.
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 64,
                block_size: 1024,
            };
            let mut sc = scratch();
            format(&mut mj, 1024, 64, UUID, incompat, &mut sc).expect("format");
            let mut j = open_journal(&mut mj);
            assert!(j.begin());
            assert!(j.append(40, &[0x41u8; 1024], &mut sc));
            assert!(j.commit(100, 0, &mut sc));
            assert!(j.begin());
            for i in 0..33u64 {
                assert!(j.append(50 + i, &[0x59u8; 1024], &mut sc), "append {i}");
            }
            // Sin commit: corte.
        }
        let mut mj = MemJournal {
            data: &mut image,
            jstart: 0,
            jlen: 64,
            block_size: 1024,
        };
        let mut j = open_journal(&mut mj);
        let mut sc = scratch();
        let mut data = scratch();
        let info = j.recover(&mut sc, &mut data);
        assert!(!info.failed);
        assert!(info.torn, "la cola sin commit se marca torn");
        assert_eq!(info.replayed_txns, 1, "solo la confirmada");
        drop(j);
        drop(mj);
        assert!(home_is(&image, 40, 0x41));
        assert!(!home_is(&image, 50, 0x59), "la rota no se reaplica");
    }

    #[test]
    fn revoke_is_honored_and_cancelled_by_rewrite() {
        let mut image = img(64);
        let incompat = INCOMPAT_REVOKE | INCOMPAT_CSUM_V3;
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 32,
                block_size: 1024,
            };
            let mut sc = scratch();
            format(&mut mj, 1024, 32, UUID, incompat, &mut sc).expect("format");
            let mut j = open_journal(&mut mj);
            // Txn 1: escribe el bloque 40.
            assert!(j.begin());
            assert!(j.append(40, &[0x41u8; 1024], &mut sc));
            assert!(j.commit(100, 0, &mut sc));
            // Txn 2: revoca el 40 (y escribe el 41 para que la txn
            // tenga descriptor además del revoke).
            assert!(j.begin());
            assert!(j.revoke(40));
            assert!(j.append(41, &[0x42u8; 1024], &mut sc));
            assert!(j.commit(101, 0, &mut sc));
            // Txn 3: reescribe el 40 (cancela el revoke) y lo
            // confirma con otro valor.
            assert!(j.begin());
            assert!(j.append(40, &[0x43u8; 1024], &mut sc));
            assert!(j.commit(102, 0, &mut sc));
        }
        let mut mj = MemJournal {
            data: &mut image,
            jstart: 0,
            jlen: 32,
            block_size: 1024,
        };
        let mut j = open_journal(&mut mj);
        let mut sc = scratch();
        let mut data = scratch();
        let info = j.recover(&mut sc, &mut data);
        assert!(!info.failed);
        assert_eq!(info.replayed_txns, 3);
        // El revoke de la txn 2 suprime el replay de la txn 1, pero
        // la txn 3 reescribe el bloque después: valor final 0x43.
        assert_eq!(info.revoke_hits, 1);
        drop(j);
        drop(mj);
        assert!(home_is(&image, 40, 0x43));
        assert!(home_is(&image, 41, 0x42));
    }

    #[test]
    fn escape_roundtrip() {
        let mut image = img(64);
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 32,
                block_size: 1024,
            };
            let mut sc = scratch();
            format(
                &mut mj,
                1024,
                32,
                UUID,
                INCOMPAT_REVOKE | INCOMPAT_CSUM_V3,
                &mut sc,
            )
            .expect("format");
            let mut j = open_journal(&mut mj);
            let mut data = [0x77u8; 1024];
            data[..4].copy_from_slice(&MAGIC.to_be_bytes());
            assert!(j.begin());
            assert!(j.append(40, &data, &mut sc));
            assert!(j.commit(100, 0, &mut sc));
        }
        // El bloque guardado en el journal lleva los 4 B a cero.
        let mut mj = MemJournal {
            data: &mut image,
            jstart: 0,
            jlen: 32,
            block_size: 1024,
        };
        let mut j = open_journal(&mut mj);
        let mut sc = scratch();
        let mut data = scratch();
        let info = j.recover(&mut sc, &mut data);
        assert!(!info.failed);
        assert_eq!(info.replayed_blocks, 1);
        drop(j);
        drop(mj);
        let off = 40 * 1024;
        assert_eq!(&image[off..off + 4], &MAGIC.to_be_bytes());
        assert!(image[off + 4..off + 1024].iter().all(|&b| b == 0x77));
    }

    #[test]
    fn checksum_tamper_fails_before_replay() {
        let mut image = img(64);
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 32,
                block_size: 1024,
            };
            let mut sc = scratch();
            format(
                &mut mj,
                1024,
                32,
                UUID,
                INCOMPAT_REVOKE | INCOMPAT_CSUM_V3,
                &mut sc,
            )
            .expect("format");
            let mut j = open_journal(&mut mj);
            assert!(j.begin());
            assert!(j.append(40, &[0x41u8; 1024], &mut sc));
            assert!(j.commit(100, 0, &mut sc));
        }
        // Corromper un byte del bloque de datos EN EL JOURNAL
        // (bloque 3: desc=1, dato=2, commit=3... el dato es el 2).
        // Localizarlo: log[1]=descriptor, log[2]=dato.
        image[2 * 1024 + 500] ^= 0xff;
        let mut mj = MemJournal {
            data: &mut image,
            jstart: 0,
            jlen: 32,
            block_size: 1024,
        };
        let mut j = open_journal(&mut mj);
        let mut sc = scratch();
        let mut data = scratch();
        let info = j.recover(&mut sc, &mut data);
        assert!(info.failed, "el tag checksum debe cazarlo");
        assert_eq!(info.replayed_blocks, 0, "nada se escribe en home");
        drop(j);
        drop(mj);
        assert!(!home_is(&image, 40, 0x41));
    }

    #[test]
    fn wraparound_recovery() {
        let mut image = img(64);
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 12,
                block_size: 1024,
            };
            let mut sc = scratch();
            format(&mut mj, 1024, 12, UUID, INCOMPAT_REVOKE, &mut sc).expect("format");
            let mut j = open_journal(&mut mj);
            // Varias txns con checkpoint para hacer dar la vuelta
            // al log de 11 bloques.
            for t in 0..4u64 {
                assert!(j.begin(), "begin {t}");
                assert!(j.append(40 + t, &[0x30u8 + t as u8; 1024], &mut sc));
                assert!(j.commit(100 + t, 0, &mut sc));
                assert!(j.checkpoint(&mut sc), "checkpoint {t}");
            }
            // Última txn sin checkpoint, con el log ya dado la vuelta.
            assert!(j.begin());
            assert!(j.append(44, &[0x44u8; 1024], &mut sc));
            assert!(j.commit(200, 0, &mut sc));
        }
        let mut mj = MemJournal {
            data: &mut image,
            jstart: 0,
            jlen: 12,
            block_size: 1024,
        };
        let mut j = open_journal(&mut mj);
        let mut sc = scratch();
        let mut data = scratch();
        let info = j.recover(&mut sc, &mut data);
        assert!(!info.failed);
        assert_eq!(info.replayed_txns, 1);
        drop(j);
        drop(mj);
        assert!(home_is(&image, 44, 0x44));
    }

    #[test]
    fn v2_legacy_tags_and_64bit() {
        let mut image = img(64);
        {
            let mut mj = MemJournal {
                data: &mut image,
                jstart: 0,
                jlen: 32,
                block_size: 1024,
            };
            let mut sc = scratch();
            format(
                &mut mj,
                1024,
                32,
                UUID,
                INCOMPAT_REVOKE | INCOMPAT_CSUM_V2 | INCOMPAT_64BIT,
                &mut sc,
            )
            .expect("format v2");
            let mut j = open_journal(&mut mj);
            assert_eq!(j.superblock().tag_bytes(), 12);
            assert!(j.begin());
            assert!(j.append(40, &[0x41u8; 1024], &mut sc));
            assert!(j.commit(100, 0, &mut sc));
        }
        let mut mj = MemJournal {
            data: &mut image,
            jstart: 0,
            jlen: 32,
            block_size: 1024,
        };
        let mut j = open_journal(&mut mj);
        let mut sc = scratch();
        let mut data = scratch();
        let info = j.recover(&mut sc, &mut data);
        assert!(!info.failed);
        assert_eq!(info.replayed_blocks, 1);
        // Tag de 64 bits decodificado a mano: bloque > 2^32.
        let mut desc = [0u8; 1024];
        wr_be32(&mut desc, 0, MAGIC);
        wr_be32(&mut desc, 4, DESCRIPTOR_BLOCK);
        wr_be32(&mut desc, 8, 7);
        // Tag legacy 64-bit: blocknr_lo, csum16, flags16, high.
        wr_be32(&mut desc, 12, 0x0000_0009);
        desc[16..18].copy_from_slice(&0u16.to_be_bytes());
        desc[18..20].copy_from_slice(&(FLAG_LAST_TAG as u16).to_be_bytes());
        wr_be32(&mut desc, 20, 0x0000_0001);
        let sb = j.superblock();
        let (tag, slot) = read_tag(&desc, &sb, 0).expect("read 64-bit tag");
        assert_eq!(tag.blocknr, (1u64 << 32) | 9);
        assert_eq!(slot, 0);
        drop(j);
        drop(mj);
        assert!(home_is(&image, 40, 0x41));
    }

    #[test]
    fn hostile() {
        assert!(hostile_selftest());
    }

    #[test]
    fn checkpoint_marks_clean() {
        let mut image = img(64);
        let mut mj = MemJournal {
            data: &mut image,
            jstart: 0,
            jlen: 32,
            block_size: 1024,
        };
        let mut sc = scratch();
        format(&mut mj, 1024, 32, UUID, INCOMPAT_REVOKE, &mut sc).expect("format");
        let mut j = open_journal(&mut mj);
        assert!(j.begin());
        assert!(j.append(40, &[0x41u8; 1024], &mut sc));
        assert!(j.commit(100, 0, &mut sc));
        assert!(j.checkpoint(&mut sc));
        assert_eq!(j.superblock().start, 0);
        drop(j);
        // Reabrir: ya no necesita recovery.
        let mut j2 = open_journal(&mut mj);
        assert!(!j2.needs_recovery());
        let mut data = scratch();
        let info = j2.recover(&mut sc, &mut data);
        assert_eq!(info.replayed_txns, 0);
        assert!(!info.failed);
    }
}
