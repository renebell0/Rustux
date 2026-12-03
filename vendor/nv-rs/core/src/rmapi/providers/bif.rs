//! PCIe atomics capability words of the bus-interface object: OBJBIF (GPU+0x1e88) +0xbf0,
//! thirteen records of a byte and a word, eight bytes apart. 0x2080182a
//! (`_nv057446rm` -> `_nv057447rm`) copies them for the GPU itself (first parameter word
//! 0); any other first word is NOT_SUPPORTED, as is a GPU without OBJBIF and KernelBif or
//! whose bus type (GPU+0x200) is not 3.
//!
//! After the original's constructors every record is zero, and the capture of an
//! initialized V100 shows zero records too; no writer was searched for.
use crate::rmapi::status;
use nv_rs_abi::NvStatus;

pub const ATOMICS_RECORDS: usize = 13;
pub const ATOMICS_PARAMS: usize = 112;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Atomics {
    pub records: [(u8, u32); ATOMICS_RECORDS],
}

impl Atomics {
    pub const fn new() -> Self {
        Self {
            records: [(0, 0); ATOMICS_RECORDS],
        }
    }
}

impl Default for Atomics {
    fn default() -> Self {
        Self::new()
    }
}

/// `_nv057447rm` on a PCIe GPU with both bus-interface objects.
pub fn supported_gpu_atomics(atomics: &Atomics, params: &mut [u8]) -> NvStatus {
    if params.len() < ATOMICS_PARAMS {
        return status::INVALID_ARGUMENT;
    }
    if params[..4] != [0; 4] {
        return status::NOT_SUPPORTED;
    }
    for (index, (flag, word)) in atomics.records.iter().enumerate() {
        params[8 + 8 * index] = *flag;
        params[12 + 8 * index..16 + 8 * index].copy_from_slice(&word.to_le_bytes());
    }
    status::OK
}
