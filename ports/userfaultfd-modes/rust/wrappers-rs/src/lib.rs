pub mod port;

#[no_mangle]
pub extern "C" fn wrap_uffd(sel: i64, spare: i64) -> u64 {
    port::wrap_uffd(sel, spare)
}
