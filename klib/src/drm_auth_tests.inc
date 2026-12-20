use super::*;

#[test]
fn permit_table() {
    // flags 0: anyone on primary, never render.
    assert_eq!(permit(0, false, false, false, false), Ok(()));
    assert_eq!(permit(0, true, true, true, true), Err(EACCES));
    // RENDER_ALLOW: render ok, primary ok regardless of auth.
    assert_eq!(permit(DRM_RENDER_ALLOW, false, false, true, false), Ok(()));
    assert_eq!(permit(DRM_RENDER_ALLOW, false, false, false, false), Ok(()));
    // MASTER: only current master (root does not bypass).
    assert_eq!(permit(DRM_MASTER, true, false, false, true), Err(EACCES));
    assert_eq!(permit(DRM_MASTER, false, true, false, false), Ok(()));
    assert_eq!(permit(DRM_MASTER, true, true, true, true), Err(EACCES));
    // AUTH: authenticated or render.
    assert_eq!(permit(DRM_AUTH, false, false, false, false), Err(EACCES));
    assert_eq!(permit(DRM_AUTH, true, false, false, false), Ok(()));
    assert_eq!(permit(DRM_AUTH | DRM_RENDER_ALLOW, false, false, true, false), Ok(()));
    // ROOT_ONLY.
    assert_eq!(permit(DRM_ROOT_ONLY, true, true, false, false), Err(EACCES));
    assert_eq!(permit(DRM_ROOT_ONLY, false, false, false, true), Ok(()));
}

#[test]
fn first_opener_is_master() {
    let mut a = MasterAuth::new();
    let m = a.open(false, 10, 1000, false).unwrap();
    assert!(a.is_current_master(m));
    assert!(a.files[m].authenticated);
    // Second opener joins the group, unauthenticated, not master.
    let c = a.open(false, 11, 1000, false).unwrap();
    assert!(!a.is_current_master(c));
    assert!(!a.files[c].authenticated);
    assert_eq!(a.files[c].group, a.files[m].group);
    // Root client is authenticated but still not master.
    let r = a.open(false, 12, 0, true).unwrap();
    assert!(a.files[r].authenticated);
    assert!(!a.is_current_master(r));
    // Render client: no group, never master.
    let v = a.open(true, 13, 1000, false).unwrap();
    assert_eq!(a.files[v].group, 0);
    assert!(!a.is_current_master(v));
}

#[test]
fn magic_flow() {
    let mut a = MasterAuth::new();
    let m = a.open(false, 10, 1000, false).unwrap();
    let c = a.open(false, 11, 1000, false).unwrap();
    let magic = a.get_magic(c).unwrap();
    assert_eq!(magic, 1);
    // Stable per file.
    assert_eq!(a.get_magic(c), Ok(1));
    // Wrong magic and zero are EINVAL.
    assert_eq!(a.auth_magic(m, 99), Err(EINVAL));
    assert_eq!(a.auth_magic(m, 0), Err(EINVAL));
    assert!(!a.files[c].authenticated);
    // Master authenticates the client; magic is one-shot.
    assert_eq!(a.auth_magic(m, magic), Ok(()));
    assert!(a.files[c].authenticated);
    assert_eq!(a.auth_magic(m, magic), Err(EINVAL));
    // getmagic still returns the consumed magic (upstream quirk).
    assert_eq!(a.get_magic(c), Ok(1));
    // A second client's magic is the next free id in the group.
    let c2 = a.open(false, 12, 1000, false).unwrap();
    assert_eq!(a.get_magic(c2), Ok(2));
    // Render file has no group: EINVAL.
    let v = a.open(true, 13, 1000, false).unwrap();
    assert_eq!(a.get_magic(v), Err(EINVAL));
    assert_eq!(a.auth_magic(v, 1), Err(EINVAL));
}

#[test]
fn set_drop_master() {
    let mut a = MasterAuth::new();
    let m = a.open(false, 10, 1000, false).unwrap();
    let c = a.open(false, 11, 1000, false).unwrap();
    // Already master: 0. Client while master current: EBUSY for
    // root, EACCES for a non-root never-master (perm first).
    assert_eq!(a.set_master(m, 10, false), Ok(()));
    assert_eq!(a.set_master(c, 11, true), Err(EBUSY));
    assert_eq!(a.set_master(c, 11, false), Err(EACCES));
    // Drop by non-master: EINVAL (root) / EACCES (never-master).
    assert_eq!(a.drop_master(c, 11, true), Err(EINVAL));
    assert_eq!(a.drop_master(c, 11, false), Err(EACCES));
    // Master drops (was_master + same tgid, no cap needed).
    assert_eq!(a.drop_master(m, 10, false), Ok(()));
    assert!(!a.is_current_master(m));
    assert_eq!(a.drop_master(m, 10, false), Err(EINVAL));
    // Client (root) becomes master with a fresh group.
    let old_group = a.files[m].group;
    assert_eq!(a.set_master(c, 11, true), Ok(()));
    assert!(a.is_current_master(c));
    assert_ne!(a.files[c].group, old_group);
    assert!(a.files[c].authenticated);
    // Old master cannot re-raise while c is current.
    assert_eq!(a.set_master(m, 10, false), Err(EBUSY));
    // c drops; m re-raises its original group without cap.
    assert_eq!(a.drop_master(c, 11, false), Ok(()));
    assert_eq!(a.set_master(m, 10, false), Ok(()));
    assert!(a.is_current_master(m));
    assert_eq!(a.files[m].group, old_group);
    // was_master but wrong tgid and no cap: EACCES.
    assert_eq!(a.drop_master(m, 999, false), Err(EACCES));
    // Render file: EINVAL once no master is current (root perm).
    assert_eq!(a.drop_master(m, 10, false), Ok(()));
    let v = a.open(true, 13, 1000, false).unwrap();
    assert_eq!(a.set_master(v, 13, true), Err(EINVAL));
}

#[test]
fn master_close_handover() {
    let mut a = MasterAuth::new();
    let m = a.open(false, 10, 1000, false).unwrap();
    let c = a.open(false, 11, 1000, false).unwrap();
    let magic = a.get_magic(c).unwrap();
    a.close(m);
    assert_eq!(a.current_group, 0);
    // Next primary opener becomes master of a fresh group; the old
    // client's magic is not in the new group.
    let m2 = a.open(false, 12, 1000, false).unwrap();
    assert!(a.is_current_master(m2));
    assert_eq!(a.auth_magic(m2, magic), Err(EINVAL));
    assert!(!a.files[c].authenticated);
    // Old client can still become master after m2 drops (root).
    assert_eq!(a.drop_master(m2, 12, false), Ok(()));
    assert_eq!(a.set_master(c, 11, true), Ok(()));
    assert!(a.is_current_master(c));
}

#[test]
fn per_file_handles() {
    let mut a = MasterAuth::new();
    let f1 = a.open(false, 10, 1000, false).unwrap();
    let f2 = a.open(false, 11, 1000, false).unwrap();
    // Same handle number in both files, different objects.
    assert_eq!(a.handle_create(f1, 3), Ok(1));
    assert_eq!(a.handle_create(f2, 5), Ok(1));
    assert_eq!(a.handle_create(f1, 5), Ok(2));
    assert_eq!(a.handle_lookup(f1, 1), Some(3));
    assert_eq!(a.handle_lookup(f2, 1), Some(5));
    assert_eq!(a.handle_lookup(f2, 2), None);
    assert_eq!(a.handle_lookup(f1, 0), None);
    assert_eq!(a.handle_lookup(f1, 9999), None);
    // Foreign delete is EINVAL and leaves the owner's handle live.
    assert_eq!(a.handle_delete(f2, 2), Err(EINVAL));
    assert_eq!(a.handle_lookup(f1, 2), Some(5));
    // Delete frees the number for lowest-free reuse.
    assert_eq!(a.handle_delete(f1, 1), Ok(3));
    assert_eq!(a.handle_delete(f1, 1), Err(EINVAL));
    assert_eq!(a.handle_create(f1, 7), Ok(1));
    assert!(a.handle_holds(f1, 7));
    assert!(!a.handle_holds(f2, 7));
    assert!(a.handle_holds(f2, 5));
    // Close returns the held objects and clears the file.
    let held = a.close(f1);
    assert_eq!(held[0], 8);
    assert_eq!(held[1], 6);
    assert!(!a.files[f1].live);
    // Table exhaustion is ENOMEM.
    for i in 0..MAX_HANDLES {
        if a.files[f2].handles[i] == 0 {
            assert!(a.handle_create(f2, 0).is_ok());
        }
    }
    assert_eq!(a.handle_create(f2, 0), Err(ENOMEM));
}

#[test]
fn file_table_bound() {
    let mut a = MasterAuth::new();
    for i in 0..MAX_FILES {
        assert!(a.open(true, i as u64, 1000, false).is_some());
    }
    assert!(a.open(true, 99, 1000, false).is_none());
}


#[test]
fn prime_cache_lifecycle() {
    let mut a = MasterAuth::new();
    let f1 = a.open(false, 10, 1000, false).unwrap();
    let f2 = a.open(false, 11, 1000, false).unwrap();
    let h1 = a.handle_create(f1, 3).unwrap();
    let h2 = a.handle_create(f2, 3).unwrap();
    assert_eq!(h1, 1);
    assert_eq!(h2, 1);
    // No association yet; bogus key/object/handle pairings fail closed.
    assert_eq!(a.prime_lookup_dma(f1, 101), None);
    assert_eq!(a.prime_lookup_handle(f1, h1), None);
    assert_eq!(a.prime_add(f1, 0, 3, h1), Err(EINVAL));
    assert_eq!(a.prime_add(f1, 101, 4, h1), Err(EINVAL));
    assert_eq!(a.prime_add(f1, 101, 3, 99), Err(EINVAL));
    assert_eq!(a.prime_add(f1, 101, 3, h1), Ok(()));
    assert_eq!(a.prime_lookup_dma(f1, 101), Some(h1));
    assert_eq!(a.prime_lookup_handle(f1, h1), Some(101));
    // Two dma-buf generations for the same object are distinct keys.
    let h1b = a.handle_create(f1, 3).unwrap();
    assert_eq!(a.prime_add(f1, 202, 3, h1b), Ok(()));
    assert_eq!(a.prime_lookup_dma(f1, 101), Some(h1));
    assert_eq!(a.prime_lookup_dma(f1, 202), Some(h1b));
    assert_ne!(h1, h1b);
    // The cache is per-file even when both files name the object.
    assert_eq!(a.prime_lookup_dma(f2, 101), None);
    assert_eq!(a.prime_add(f2, 101, 3, h2), Ok(()));
    assert_eq!(a.prime_lookup_dma(f2, 101), Some(h2));
    // Deleting the handle removes its PRIME association before the
    // number can be reused for an unrelated object; a second generation
    // association on another handle is unaffected.
    assert_eq!(a.handle_delete(f1, h1), Ok(3));
    assert_eq!(a.prime_lookup_dma(f1, 101), None);
    assert_eq!(a.prime_lookup_handle(f1, h1), None);
    assert_eq!(a.prime_lookup_dma(f1, 202), Some(h1b));
    let reuse = a.handle_create(f1, 7).unwrap();
    assert_eq!(reuse, h1);
    assert_eq!(a.prime_lookup_handle(f1, reuse), None);
    // File close drops every association with the file.
    a.close(f2);
    assert_eq!(a.prime_lookup_dma(f2, 101), None);
}
