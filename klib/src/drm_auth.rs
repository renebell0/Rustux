//! drm_auth — DRM master/authentication + per-file GEM handle model
//! (run-661, closes NV-577-1).
//!
//! Pure, host-testable transcription of the Linux DRM core model in
//! drivers/gpu/drm/drm_auth.c (master groups, GET_MAGIC/AUTH_MAGIC,
//! SET_MASTER/DROP_MASTER permission rules), drm_ioctl.c
//! (drm_ioctl_permit flag checks), drm_file.c (open: first primary
//! opener becomes master, root is always authenticated; render
//! clients get no master) and drm_gem.c (per-file object_idr handle
//! table: handles are file-private, lowest-free from 1, deleting an
//! unknown handle is -EINVAL, looking one up for MAP_DUMB/ADDFB2 is
//! -ENOENT). The live tables live in kernel/src/kms.rs; this model
//! owns every state transition and errno so the port harness and
//! the kernel share one definition.
//!
//! Bounds are this rung's, not upstream's: MAX_FILES concurrent DRM
//! files, MAX_HANDLES GEM handles per file (the kernel GEM table
//! itself holds 16 objects). Exhaustion is -ENOMEM, the errno
//! idr_alloc failure surfaces as upstream.

pub const EINVAL: i32 = -22;
pub const EACCES: i32 = -13;
pub const EBUSY: i32 = -16;
pub const ENOENT: i32 = -2;
pub const ENOMEM: i32 = -12;

/// drm_ioctl_flags (include/drm/drm_ioctl.h).
pub const DRM_AUTH: u32 = 1 << 0;
pub const DRM_MASTER: u32 = 1 << 1;
pub const DRM_ROOT_ONLY: u32 = 1 << 2;
pub const DRM_RENDER_ALLOW: u32 = 1 << 5;

pub const MAX_FILES: usize = 32;
pub const MAX_HANDLES: usize = 16;

/// drm_ioctl_permit (drm_ioctl.c): ROOT_ONLY needs CAP_SYS_ADMIN,
/// AUTH needs authenticated (or render), MASTER needs the current
/// master, and render clients may only run RENDER_ALLOW ioctls.
/// Every refusal is -EACCES.
pub fn permit(
    flags: u32,
    authenticated: bool,
    is_current_master: bool,
    is_render: bool,
    capable_sys_admin: bool,
) -> Result<(), i32> {
    if flags & DRM_ROOT_ONLY != 0 && !capable_sys_admin {
        return Err(EACCES);
    }
    if flags & DRM_AUTH != 0 && !is_render && !authenticated {
        return Err(EACCES);
    }
    if flags & DRM_MASTER != 0 && !is_current_master {
        return Err(EACCES);
    }
    if flags & DRM_RENDER_ALLOW == 0 && is_render {
        return Err(EACCES);
    }
    Ok(())
}

/// One drm_file: master-group membership, auth state, magic, and
/// the per-file GEM handle table (object slot + 1; 0 = free).
/// Handle numbers are index + 1, lowest-free like idr_alloc(1..).
#[derive(Clone, Copy)]
pub struct DrmFile {
    pub live: bool,
    pub render: bool,
    pub is_master: bool,
    pub was_master: bool,
    pub authenticated: bool,
    /// Master group id; 0 = none (render clients).
    pub group: u32,
    /// GET_MAGIC value; 0 = never allocated. Retained after
    /// AUTH_MAGIC consumes it (upstream idr_replace NULL keeps the
    /// id allocated and drm_getmagic returns the same dead magic).
    pub magic: u32,
    pub magic_live: bool,
    /// Opener tgid; was_master files keep the original owner for
    /// drm_master_check_perm (drm_file_update_pid skips them).
    pub tgid: u64,
    pub uid: u32,
    pub handles: [u8; MAX_HANDLES],
    /// PRIME cache parallel to `handles` (drm_prime_file_private):
    /// entry `handle - 1` carries the dma-buf identity key (the
    /// pseudo-inode number, nonzero) when that handle has been
    /// exported to / imported from a dma-buf. Upstream keeps two
    /// rbtrees keyed by dma_buf identity and handle; the identity
    /// key is important because several dma-buf generations can
    /// coexist for one GEM object after export-cache invalidation.
    /// The parallel array preserves the important semantics: lookup
    /// by dma-buf returns the SAME handle inside this file, duplicate
    /// handles can carry separate cache entries, and deleting a
    /// handle removes its cache entry.
    pub prime: [u64; MAX_HANDLES],
}

const FILE_EMPTY: DrmFile = DrmFile {
    live: false,
    render: false,
    is_master: false,
    was_master: false,
    authenticated: false,
    group: 0,
    magic: 0,
    magic_live: false,
    tgid: 0,
    uid: 0,
    handles: [0; MAX_HANDLES],
    prime: [0; MAX_HANDLES],
};

/// The device side: file table + which master group is current.
pub struct MasterAuth {
    pub files: [DrmFile; MAX_FILES],
    /// dev->master's group; 0 = no current master.
    pub current_group: u32,
    next_group: u32,
}

impl MasterAuth {
    pub const fn new() -> Self {
        MasterAuth {
            files: [FILE_EMPTY; MAX_FILES],
            current_group: 0,
            next_group: 1,
        }
    }

    fn fresh_group(&mut self) -> u32 {
        let g = self.next_group;
        self.next_group = self.next_group.wrapping_add(1).max(1);
        g
    }

    /// drm_open_helper + drm_master_open: a render client gets no
    /// master; the first primary opener (no current master) mints
    /// a master group and becomes master; later primary openers
    /// join the current master's group unauthenticated. Root is
    /// always authenticated (drm_file_alloc). None = table full.
    pub fn open(&mut self, render: bool, tgid: u64, uid: u32, capable: bool) -> Option<usize> {
        let idx = self.files.iter().position(|f| !f.live)?;
        let mut f = DrmFile {
            live: true,
            render,
            authenticated: capable,
            tgid,
            uid,
            ..FILE_EMPTY
        };
        if !render {
            if self.current_group == 0 {
                let g = self.fresh_group();
                f.group = g;
                f.is_master = true;
                f.was_master = true;
                f.authenticated = true;
                self.current_group = g;
            } else {
                f.group = self.current_group;
            }
        }
        self.files[idx] = f;
        Some(idx)
    }

    /// drm_master_release + drm_gem_release: closing the current
    /// master drops mastership (the group survives in its other
    /// files); the magic dies with the file. Returns the object
    /// slots (value - 1) the caller must unref, in handle order.
    pub fn close(&mut self, idx: usize) -> [u8; MAX_HANDLES] {
        let f = self.files[idx];
        if !f.live {
            return [0; MAX_HANDLES];
        }
        if self.is_current_master(idx) {
            self.current_group = 0;
        }
        self.files[idx] = FILE_EMPTY;
        f.handles
    }

    pub fn is_current_master(&self, idx: usize) -> bool {
        let f = &self.files[idx];
        f.live && f.is_master && f.group != 0 && f.group == self.current_group
    }

    /// drm_file_update_pid: non-master files track the caller's
    /// tgid; was_master files keep the original owner.
    pub fn touch(&mut self, idx: usize, tgid: u64) {
        let f = &mut self.files[idx];
        if f.live && !f.was_master {
            f.tgid = tgid;
        }
    }

    /// drm_getmagic: allocate the lowest free magic in the file's
    /// master group (from 1), or return the existing one — even
    /// after AUTH_MAGIC consumed it.
    pub fn get_magic(&mut self, idx: usize) -> Result<u32, i32> {
        let f = self.files[idx];
        if !f.live || f.group == 0 {
            return Err(EINVAL);
        }
        if f.magic != 0 {
            return Ok(f.magic);
        }
        let mut m = 1u32;
        while self
            .files
            .iter()
            .any(|x| x.live && x.group == f.group && x.magic == m)
        {
            m += 1;
        }
        self.files[idx].magic = m;
        self.files[idx].magic_live = true;
        Ok(m)
    }

    /// drm_authmagic: the magic must name a live entry in the
    /// caller's master group; success authenticates that file and
    /// consumes the magic (one-shot). Unknown/consumed = -EINVAL.
    /// (The DRM_MASTER permit check is the caller's, like upstream.)
    pub fn auth_magic(&mut self, idx: usize, magic: u32) -> Result<(), i32> {
        let group = self.files[idx].group;
        if group == 0 || magic == 0 {
            return Err(EINVAL);
        }
        let Some(target) = self.files.iter().position(|x| {
            x.live && x.group == group && x.magic == magic && x.magic_live
        }) else {
            return Err(EINVAL);
        };
        self.files[target].authenticated = true;
        self.files[target].magic_live = false;
        Ok(())
    }

    /// drm_master_check_perm: was_master + same tgid, or
    /// CAP_SYS_ADMIN; else -EACCES.
    fn check_perm(&self, idx: usize, tgid: u64, capable: bool) -> Result<(), i32> {
        let f = &self.files[idx];
        if f.was_master && f.tgid == tgid {
            return Ok(());
        }
        if !capable {
            return Err(EACCES);
        }
        Ok(())
    }

    /// drm_setmaster_ioctl, upstream check order: perm, already
    /// current (0), another master current (-EBUSY), no master
    /// group (-EINVAL, render), not is_master (mint a fresh group
    /// and become its master), else re-raise the dropped group.
    pub fn set_master(&mut self, idx: usize, tgid: u64, capable: bool) -> Result<(), i32> {
        self.check_perm(idx, tgid, capable)?;
        if self.is_current_master(idx) {
            return Ok(());
        }
        if self.current_group != 0 {
            return Err(EBUSY);
        }
        if self.files[idx].group == 0 {
            return Err(EINVAL);
        }
        if !self.files[idx].is_master {
            let g = self.fresh_group();
            let f = &mut self.files[idx];
            f.group = g;
            f.is_master = true;
            f.authenticated = true;
            // The old group's magic belonged to that group's map;
            // a fresh master starts with no magic (upstream: the
            // file's magic was allocated in the old master's
            // magic_map and is not carried over — getmagic would
            // return the stale number without allocating; we clear
            // it so the new group's map stays consistent, a
            // documented divergence in an unobservable corner:
            // the stale magic could never authenticate anyone,
            // auth looks in the caller's group map).
            f.magic = 0;
            f.magic_live = false;
        }
        self.files[idx].was_master = true;
        self.current_group = self.files[idx].group;
        Ok(())
    }

    /// drm_dropmaster_ioctl: perm, then only the current master
    /// may drop (-EINVAL otherwise). is_master/was_master stay.
    pub fn drop_master(&mut self, idx: usize, tgid: u64, capable: bool) -> Result<(), i32> {
        self.check_perm(idx, tgid, capable)?;
        if !self.is_current_master(idx) || self.current_group == 0 {
            return Err(EINVAL);
        }
        self.current_group = 0;
        Ok(())
    }

    // ---- per-file GEM handles (drm_gem.c object_idr) ----

    /// drm_gem_handle_create: lowest free handle from 1 naming
    /// object slot `obj` (0-based). -ENOMEM when the table is full.
    pub fn handle_create(&mut self, idx: usize, obj: u8) -> Result<u32, i32> {
        let f = &mut self.files[idx];
        let Some(slot) = f.handles.iter().position(|&h| h == 0) else {
            return Err(ENOMEM);
        };
        f.handles[slot] = obj + 1;
        Ok(slot as u32 + 1)
    }

    /// drm_gem_object_lookup: object slot for a handle in THIS
    /// file, None for a foreign/unknown handle.
    pub fn handle_lookup(&self, idx: usize, handle: u32) -> Option<u8> {
        if handle == 0 || handle as usize > MAX_HANDLES {
            return None;
        }
        match self.files[idx].handles[(handle - 1) as usize] {
            0 => None,
            v => Some(v - 1),
        }
    }

    /// drm_gem_handle_delete (DESTROY_DUMB / GEM_CLOSE): unknown
    /// or foreign handle is -EINVAL; success returns the object
    /// slot to unref. drm_gem_object_release_handle removes the
    /// handle's PRIME cache entry before the idr slot drops.
    pub fn handle_delete(&mut self, idx: usize, handle: u32) -> Result<u8, i32> {
        let obj = self.handle_lookup(idx, handle).ok_or(EINVAL)?;
        self.files[idx].handles[(handle - 1) as usize] = 0;
        self.files[idx].prime[(handle - 1) as usize] = 0;
        Ok(obj)
    }

    /// True if this file holds any handle to object slot `obj` —
    /// the drm_vma_node_is_allowed analogue for mmap.
    pub fn handle_holds(&self, idx: usize, obj: u8) -> bool {
        self.files[idx].handles.contains(&(obj + 1))
    }

    // ---- PRIME per-file dma-buf/handle cache (drm_prime.c) ----

    /// drm_prime_add_buf_handle: remember that `handle` in this file
    /// names dma-buf identity `dma_key` (its nonzero pseudo-inode).
    /// `obj` is the handle's object slot, validated so cache and
    /// handle tables cannot disagree. Storage is parallel to the
    /// bounded handle table, so the cache cannot outgrow it; the
    /// caller must already have created the handle.
    pub fn prime_add(&mut self, idx: usize, dma_key: u64, obj: u8, handle: u32) -> Result<(), i32> {
        if dma_key == 0 || self.handle_lookup(idx, handle) != Some(obj) {
            return Err(EINVAL);
        }
        self.files[idx].prime[(handle - 1) as usize] = dma_key;
        Ok(())
    }

    /// drm_prime_lookup_buf_handle: the SAME per-file handle already
    /// associated with this dma-buf identity, or None when importing
    /// it here for the first time. This is deliberately not keyed by
    /// GEM object: upstream keys the cache by struct dma_buf pointer,
    /// and old/new dma-buf generations may share one object.
    pub fn prime_lookup_dma(&self, idx: usize, dma_key: u64) -> Option<u32> {
        if dma_key == 0 {
            return None;
        }
        let f = &self.files[idx];
        (0..MAX_HANDLES).find_map(|i| {
            (f.handles[i] != 0 && f.prime[i] == dma_key).then_some(i as u32 + 1)
        })
    }

    /// drm_prime_lookup_buf_by_handle: the dma-buf identity already
    /// exported from / imported through this exact handle, if any.
    pub fn prime_lookup_handle(&self, idx: usize, handle: u32) -> Option<u64> {
        if handle == 0 || handle as usize > MAX_HANDLES {
            return None;
        }
        match self.files[idx].prime[(handle - 1) as usize] {
            0 => None,
            v => Some(v),
        }
    }
}

impl Default for MasterAuth {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    include!("drm_auth_tests.inc");
}
